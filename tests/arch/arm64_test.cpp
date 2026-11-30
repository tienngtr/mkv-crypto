// SPDX-License-Identifier: MIT
// Direct checks of the AArch64 kernels against the portable MKV-128 code.
#include "arch/arm64/kernels.hpp"
#include "ghash_check.hpp"
#include "support.hpp"
#include "tcvn_vectors.hpp"

#include <gtest/gtest.h>

namespace mkv::test {
namespace {

using Ctr = void (*)(const Block*, const detail::Iv96&, const Block&, std::uint32_t, Byte*,
                     const Byte*) noexcept;

// One set of NEON kernels; the tests check every set this machine runs.
struct NeonSet {
    const char* name;
    backend::Cipher cipher;
    void (*twice)(const Block*, Block*) noexcept;
    Block (*block)(const Block*, Block) noexcept;
    Block (*prepare_prefix)(const Block*, const detail::Iv96&) noexcept;
    void (*prepare_prefixes)(const Block*, const detail::Iv96*, Block*, std::size_t) noexcept;
    Ctr ctr2, ctr3, ctr4, ctr6, prefix_ctr16;
    void (*wide_keys)(const Block*, std::uint32_t*) noexcept;
    void (*wide_ctr16)(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                       const Byte*) noexcept;
    bool (*sbox_selftest)() noexcept;
};

#define MKV_NEON_SET(isa, cipher)                                                                  \
    NeonSet {                                                                                      \
        #isa, cipher, detail::isa::neon_twice, detail::isa::neon_block,                            \
            detail::isa::neon_prepare_prefix, detail::isa::neon_prepare_prefixes,                  \
            detail::isa::neon_ctr2, detail::isa::neon_ctr3, detail::isa::neon_ctr4,                \
            detail::isa::neon_ctr6, detail::isa::neon_prefix_ctr16, detail::isa::neon_wide_keys,   \
            detail::isa::neon_wide_ctr16, detail::isa::neon_sbox_selftest                          \
    }
const NeonSet all_sets[] = {MKV_NEON_SET(armv8, backend::Cipher::arm64_neon),
                            MKV_NEON_SET(sha3, backend::Cipher::arm64_neon_sha3)};
#undef MKV_NEON_SET

template <class Check> void for_each_set(Check check) {
    for (const auto& set : all_sets) {
        if (!backend::available(set.cipher))
            continue;
        SCOPED_TRACE(set.name);
        check(set);
    }
}

// The NEON key schedule gives the standard round keys before
// fold_box_constant adapts them to the NEON S-box.
TEST(Arm64, NeonKeyScheduleMatchesTcvnA13) {
    for_each_set([](const NeonSet& set) {
        detail::Schedule keys;
        detail::expand(hex_array<32>(tcvn::a13_key), keys.data(), set.twice);
        for (unsigned i = 0; i < detail::round_keys; ++i)
            EXPECT_TRUE(same_bytes(keys[i], hex_array<16>(tcvn::a13_round_keys[i])))
                << "round key " << i;
    });
}

TEST(Arm64, NeonBlockWithFoldedKeysMatchesTcvnA13) {
    for_each_set([](const NeonSet& set) {
        detail::Schedule keys;
        detail::expand(hex_array<32>(tcvn::a13_key), keys.data(), set.twice);
        detail::fold_box_constant(keys.data());
        const auto ciphertext = set.block(keys.data(), hex_array<16>(tcvn::a13_plaintext));
        EXPECT_TRUE(same_bytes(ciphertext, hex_array<16>(tcvn::a13_ciphertext)));
    });
}

TEST(Arm64, NeonPrefixesMatchPreparePrefix) {
    for_each_set([](const NeonSet& set) {
        Key256 key;
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(7 * i + 1);
        detail::Schedule keys;
        detail::expand(key, keys.data(), set.twice);
        detail::fold_box_constant(keys.data());
        std::array<detail::Iv96, 9> nonces;
        for (unsigned k = 0; k < nonces.size(); ++k)
            for (unsigned i = 0; i < 12; ++i)
                nonces[k][i] = static_cast<Byte>(k * 31 + i);
        for (unsigned count = 1; count <= nonces.size(); ++count) {
            std::array<Block, 9> prefixes{};
            set.prepare_prefixes(keys.data(), nonces.data(), prefixes.data(), count);
            for (unsigned k = 0; k < count; ++k)
                EXPECT_TRUE(same_bytes(prefixes[k], set.prepare_prefix(keys.data(), nonces[k])))
                    << count << " nonces, nonce " << k;
        }
    });
}

TEST(Arm64, NeonSboxMatchesDefinition) {
    for_each_set([](const NeonSet& set) { EXPECT_TRUE(set.sbox_selftest()); });
}

TEST(Arm64, PmullGhashMatchesPortable) {
    if (!backend::available(Ghash::arm64_pmull))
        GTEST_SKIP() << "PMULL unavailable";
    expect_ghash_matches_portable("arm64-pmull", detail::pmull_powers, detail::pmull_hash);
}

// Each lane of both CTR entry points must match the portable block on the
// same counter, including carries across the counter bytes.
TEST(Arm64, NeonSmallCtrMatchesPortableBlocks) {
    for_each_set([](const NeonSet& set) {
        Key256 key;
        Nonce nonce;
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(3 * i);
        for (unsigned i = 0; i < nonce.size(); ++i)
            nonce[i] = static_cast<Byte>(0x50 + i);
        detail::Schedule keys, canonical;
        detail::expand(key, keys.data(), set.twice);
        detail::fold_box_constant(keys.data());
        detail::expand(key, canonical.data(), detail::portable_twice);
        struct Kernel {
            unsigned width;
            Ctr run;
        };
        const Kernel kernels[] = {{2, set.ctr2}, {3, set.ctr3}, {4, set.ctr4}, {6, set.ctr6}};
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
                    EXPECT_TRUE(same_bytes(expected, std::span(output).subspan(16 * i, 16)))
                        << kernel.width << " blocks, counter " << first << ", lane " << i;
                }
            }
    });
}

TEST(Arm64, NeonCtrLanesMatchPortableBlocks) {
    for_each_set([](const NeonSet& set) {
        Key256 key;
        Nonce nonce;
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(i);
        for (unsigned i = 0; i < nonce.size(); ++i)
            nonce[i] = static_cast<Byte>(0x20 + i);
        detail::Schedule keys, canonical;
        detail::expand(key, keys.data(), set.twice);
        detail::fold_box_constant(keys.data());
        detail::expand(key, canonical.data(), detail::portable_twice);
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
                    EXPECT_TRUE(same_bytes(expected, std::span(output).subspan(16 * i, 16)))
                        << (from_wide ? "wide keys" : "round keys") << ", counter " << first
                        << ", lane " << i;
                }
            }
        }
    });
}

} // namespace
} // namespace mkv::test
