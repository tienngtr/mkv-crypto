// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Direct checks of the WebAssembly SIMD128 kernels against the portable MKV-128 code.
#include "arch/wasm/kernels.hpp"
#include "ghash_check.hpp"
#include "support.hpp"
#include "tcvn_vectors.hpp"

#include <gtest/gtest.h>

namespace mkv::test {
namespace {

using Ctr = void (*)(const Block*, const detail::Iv96&, const Block&, std::uint32_t, Byte*,
                     const Byte*) noexcept;

struct Simd128Kernels {
    static constexpr auto double_round = detail::simd128_double_round;
    static constexpr auto block = detail::simd128_block;
    static constexpr auto prepare_prefix = detail::simd128_prepare_prefix;
    static constexpr auto prepare_prefixes = detail::simd128_prepare_prefixes;
    static constexpr auto ctr2 = detail::simd128_ctr2;
    static constexpr auto ctr3 = detail::simd128_ctr3;
    static constexpr auto prefix_ctr16 = detail::simd128_prefix_ctr16;
    static constexpr auto wide_keys = detail::simd128_wide_keys;
    static constexpr auto wide_ctr16 = detail::simd128_wide_ctr16;
    static constexpr auto sbox_selftest = detail::simd128_sbox_selftest;
};

template <class Check> void for_each_set(Check check) { check(Simd128Kernels{}); }

// The SIMD128 key schedule gives the standard round keys before
// fold_sbox_constant adapts them to the SIMD128 S-box.
TEST(Wasm, Simd128KeyScheduleMatchesTcvnA13) {
    for_each_set([](auto set) {
        detail::Schedule keys;
        detail::expand(hex_array<32>(tcvn::a13_key), keys, set.double_round);
        for (unsigned i = 0; i < detail::round_keys; ++i)
            EXPECT_TRUE(std::ranges::equal(keys[i], hex_array<16>(tcvn::a13_round_keys[i])))
                << "round key " << i;
    });
}

TEST(Wasm, Simd128BlockWithFoldedKeysMatchesTcvnA13) {
    for_each_set([](auto set) {
        detail::Schedule keys;
        detail::expand(hex_array<32>(tcvn::a13_key), keys, set.double_round);
        detail::fold_sbox_constant(keys);
        const auto ciphertext = set.block(keys.data(), hex_array<16>(tcvn::a13_plaintext));
        EXPECT_TRUE(std::ranges::equal(ciphertext, hex_array<16>(tcvn::a13_ciphertext)));
    });
}

TEST(Wasm, Simd128PrefixesMatchPreparePrefix) {
    for_each_set([](auto set) {
        Key256 key;
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(7 * i + 1);
        detail::Schedule keys;
        detail::expand(key, keys, set.double_round);
        detail::fold_sbox_constant(keys);
        std::array<detail::Iv96, 40> nonces;
        for (unsigned k = 0; k < nonces.size(); ++k)
            for (unsigned i = 0; i < 12; ++i)
                nonces[k][i] = static_cast<Byte>(k * 31 + i * (k % 7 + 1));
        for (unsigned count = 1; count <= nonces.size(); ++count) {
            std::array<Block, 40> prefixes{};
            set.prepare_prefixes(keys.data(), nonces.data(), prefixes.data(), count);
            for (unsigned k = 0; k < count; ++k)
                EXPECT_TRUE(
                    std::ranges::equal(prefixes[k], set.prepare_prefix(keys.data(), nonces[k])))
                    << count << " nonces, nonce " << k;
        }
    });
}

TEST(Wasm, Simd128SboxMatchesDefinition) {
    for_each_set([](auto set) { EXPECT_TRUE(set.sbox_selftest()); });
}

// Each lane of both CTR entry points must match the portable block on the
// same counter, including carries across the counter bytes.
TEST(Wasm, Simd128SmallCtrMatchesPortableBlocks) {
    for_each_set([](auto set) {
        Key256 key;
        Nonce nonce;
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(3 * i);
        for (unsigned i = 0; i < nonce.size(); ++i)
            nonce[i] = static_cast<Byte>(0x50 + i);
        detail::Schedule keys, canonical;
        detail::expand(key, keys, set.double_round);
        detail::fold_sbox_constant(keys);
        detail::expand(key, canonical, detail::portable_double_round);
        detail::portable_prepare(canonical);
        struct Kernel {
            unsigned width;
            Ctr run;
        };
        const Kernel kernels[] = {{2, set.ctr2}, {3, set.ctr3}};
        for (const auto& kernel : kernels)
            for (std::uint32_t first : {1u, 0xfeu, 0xfffffffdu}) {
                std::array<Byte, 96> input, output;
                for (unsigned i = 0; i < input.size(); ++i)
                    input[i] = static_cast<Byte>(i * 5);
                kernel.run(keys.data(), nonce, Block{}, first, output.data(), input.data());
                for (unsigned i = 0; i < kernel.width; ++i) {
                    auto expected = detail::portable_block(canonical.data(),
                                                           detail::counter_block(nonce, first + i));
                    for (unsigned j = 0; j < 16; ++j)
                        expected[j] ^= input[16 * i + j];
                    EXPECT_TRUE(std::ranges::equal(expected, std::span(output).subspan(16 * i, 16)))
                        << kernel.width << " blocks, counter " << first << ", lane " << i;
                }
            }
    });
}

TEST(Wasm, Simd128CtrLanesMatchPortableBlocks) {
    for_each_set([](auto set) {
        Key256 key;
        Nonce nonce;
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(i);
        for (unsigned i = 0; i < nonce.size(); ++i)
            nonce[i] = static_cast<Byte>(0x20 + i);
        detail::Schedule keys, canonical;
        detail::expand(key, keys, set.double_round);
        detail::fold_sbox_constant(keys);
        detail::expand(key, canonical, detail::portable_double_round);
        detail::portable_prepare(canonical);
        const auto prefix = set.prepare_prefix(keys.data(), nonce);
        alignas(64) static std::uint32_t wide[16 * detail::round_keys];
        set.wide_keys(keys.data(), wide);
        for (bool from_wide : {false, true}) {
            for (std::uint32_t first : {1u, 0xf8u, 0xfff8u, 0xfffff8u, 0xfffffff0u}) {
                std::array<Byte, 256> output;
                if (from_wide)
                    set.wide_ctr16(wide, prefix, first, output.data(), nullptr);
                else
                    set.prefix_ctr16(keys.data(), nonce, prefix, first, output.data(), nullptr);
                for (unsigned i = 0; i < 16; ++i) {
                    const auto expected = detail::portable_block(
                        canonical.data(), detail::counter_block(nonce, first + i));
                    EXPECT_TRUE(std::ranges::equal(expected, std::span(output).subspan(16 * i, 16)))
                        << (from_wide ? "wide keys" : "round keys") << ", counter " << first
                        << ", lane " << i;
                }
            }
        }
    });
}

// Every run length up to five groups of eight, so that runs end in whole
// groups, padded groups and portable-mul runs, split in two calls.
TEST(Wasm, Simd128GhashMatchesPortable) {
    ASSERT_TRUE(backend::available(backend::Ghash::wasm_simd128));
    expect_ghash_matches_portable("wasm-simd128", detail::simd128_ghash_powers,
                                  detail::simd128_ghash);
}

// The dot-product GHASH is slower than portable-mul on some phone cores,
// which a module cannot detect, so only callers select it.
TEST(Wasm, AutomaticGhashIsPortableMul) {
    EXPECT_EQ(Gcm(Key256{}).ghash(), backend::Ghash::portable_mul)
        << "the automatic GHASH must stay portable-mul in every WebAssembly build";
    const auto selected =
        Gcm::create(Key256{}, backend::Cipher::automatic, backend::Ghash::wasm_simd128);
    ASSERT_TRUE(selected.has_value()) << "wasm-simd128 GHASH must stay selectable";
    EXPECT_EQ(selected->ghash(), backend::Ghash::wasm_simd128);
}

} // namespace
} // namespace mkv::test
