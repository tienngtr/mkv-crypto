// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Direct checks of the x86 kernels against the portable MKV-128 code.
#include "arch/x86/kernels.hpp"
#include "ghash_check.hpp"
#include "support.hpp"
#include "tcvn_vectors.hpp"

#include <gtest/gtest.h>

namespace mkv::test {
namespace {

// The SIMD key schedule gives the standard round keys before
// fold_sbox_constant adapts them to the SIMD S-boxes.
TEST(X86, Ssse3KeyScheduleMatchesTcvnA13) {
    if (!backend::available(Cipher::x86_ssse3))
        GTEST_SKIP() << "SSSE3 unavailable";
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::ssse3_double_round);
    for (unsigned i = 0; i < detail::round_keys; ++i)
        EXPECT_TRUE(std::ranges::equal(keys[i], hex_array<16>(tcvn::a13_round_keys[i])))
            << "round key " << i;
}

TEST(X86, Avx2KeyScheduleMatchesTcvnA13) {
    if (!backend::available(Cipher::x86_avx2))
        GTEST_SKIP() << "AVX2 unavailable";
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::avx2_double_round);
    for (unsigned i = 0; i < detail::round_keys; ++i)
        EXPECT_TRUE(std::ranges::equal(keys[i], hex_array<16>(tcvn::a13_round_keys[i])))
            << "round key " << i;
}

TEST(X86, Ssse3BlockWithFoldedKeysMatchesTcvnA13) {
    if (!backend::available(Cipher::x86_ssse3))
        GTEST_SKIP() << "SSSE3 unavailable";
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::ssse3_double_round);
    detail::fold_sbox_constant(keys);
    const auto ciphertext = detail::ssse3_block(keys.data(), hex_array<16>(tcvn::a13_plaintext));
    EXPECT_TRUE(std::ranges::equal(ciphertext, hex_array<16>(tcvn::a13_ciphertext)));
}

TEST(X86, ClmulGhashMatchesPortable) {
    if (backend::available(Ghash::x86_pclmul))
        expect_ghash_matches_portable("x86-pclmul", detail::pclmul_powers, detail::pclmul_hash);
    if (backend::available(Ghash::x86_vpclmul))
        expect_ghash_matches_portable("x86-vpclmul", detail::pclmul_powers, detail::vpclmul_hash);
}

// Counts up to 70 run the batches of 32 nonces in byte planes, padded ones
// and the four-at-a-time path for short remainders.
TEST(X86, Avx2PrefixesMatchPreparePrefix) {
    if (!backend::available(Cipher::x86_avx2))
        GTEST_SKIP() << "AVX2 unavailable";
    Key256 key;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(7 * i + 1);
    detail::Schedule keys;
    detail::expand(key, keys, detail::ssse3_double_round);
    detail::fold_sbox_constant(keys);
    std::array<detail::Iv96, 70> nonces;
    for (unsigned k = 0; k < nonces.size(); ++k)
        for (unsigned i = 0; i < 12; ++i)
            nonces[k][i] = static_cast<Byte>(k * 31 + i * (k % 7 + 1));
    for (unsigned count = 1; count <= nonces.size(); ++count) {
        std::array<Block, 70> prefixes{};
        detail::avx2_prepare_prefixes(keys.data(), nonces.data(), prefixes.data(), count);
        for (unsigned k = 0; k < count; ++k)
            EXPECT_TRUE(
                std::ranges::equal(prefixes[k], detail::prepare_prefix(keys.data(), nonces[k])))
                << count << " nonces, nonce " << k;
    }
}

TEST(X86, Avx2SboxMatchesDefinition) {
    if (!backend::available(Cipher::x86_avx2))
        GTEST_SKIP() << "AVX2 unavailable";
    EXPECT_TRUE(detail::avx2_sbox_selftest());
}

// Each SIMD lane must match the portable block on the same counter,
// including carries across the counter bytes.
TEST(X86, CtrLanesMatchPortableBlocks) {
    Key256 key;
    Nonce nonce;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i);
    for (unsigned i = 0; i < nonce.size(); ++i)
        nonce[i] = static_cast<Byte>(0x20 + i);
    detail::Schedule keys, canonical;
    detail::expand(key, keys, detail::ssse3_double_round);
    detail::fold_sbox_constant(keys);
    detail::expand(key, canonical, detail::portable_double_round);
    detail::portable_prepare(canonical);

    struct Kernel {
        Cipher cipher;
        unsigned width;
        void (*run)(const Block*, const detail::Iv96&, const Block&, std::uint32_t, Byte*,
                    const Byte*) noexcept;
    };

    const Kernel kernels[] = {
        {Cipher::x86_ssse3, 16, detail::ssse3_prefix_ctr16},
        {Cipher::x86_avx2, 2, detail::avx2_ctr2},
        {Cipher::x86_avx2, 4, detail::avx2_ctr4},
        {Cipher::x86_avx2, 6, detail::avx2_ctr6},
        {Cipher::x86_avx2, 8, detail::avx2_ctr8},
        {Cipher::x86_avx2, 32, detail::avx2_prefix_ctr32},
        {Cipher::x86_avx2, 32, detail::skylake_prefix_ctr32},
        {Cipher::x86_gfni, 32, detail::gfni_prefix_ctr32},
        {Cipher::x86_avx512_vbmi, 64, detail::vbmi_prefix_ctr64},
    };
    for (const auto& kernel : kernels) {
        if (!backend::available(kernel.cipher))
            continue;
        const auto prefix = detail::prepare_prefix(keys.data(), nonce);
        static std::array<Byte, 1024> output;
        for (std::uint32_t first : {1u, 0xf0u, 0xfff0u, 0xfffff0u, 0xffffffe0u}) {
            kernel.run(keys.data(), nonce, prefix, first, output.data(), nullptr);
            for (unsigned i = 0; i < kernel.width; ++i) {
                const auto expected = detail::portable_block(
                    canonical.data(), detail::counter_block(nonce, first + i));
                EXPECT_TRUE(std::ranges::equal(expected, std::span(output).subspan(16 * i, 16)))
                    << backend::name(kernel.cipher) << " counter " << first << " lane " << i;
            }
        }
    }
}

} // namespace
} // namespace mkv::test
