// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include "mkv128/mkv128.hpp"
#include "support.hpp"
#include "tcvn_vectors.hpp"

#include <gtest/gtest.h>

namespace mkv::test {
namespace {

TEST(Mkv128, PortableKeyScheduleMatchesTcvnA13) {
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::portable_double_round);
    for (unsigned i = 0; i < detail::round_keys; ++i)
        EXPECT_TRUE(std::ranges::equal(keys[i], hex_array<16>(tcvn::a13_round_keys[i])))
            << "round key " << i;
}

TEST(Mkv128, PortableBlockMatchesTcvnA13) {
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::portable_double_round);
    detail::portable_prepare(keys);
    const auto ciphertext = detail::portable_block(keys.data(), hex_array<16>(tcvn::a13_plaintext));
    EXPECT_TRUE(std::ranges::equal(ciphertext, hex_array<16>(tcvn::a13_ciphertext)));
}

// Table 1 of the draft (§2.4.1): row a, column b holds S(16 a + b).
constexpr Byte spec_sbox[256] = {
    0x01, 0x11, 0x91, 0xE1, 0xD1, 0xB1, 0x71, 0x61, 0xF1, 0x21, 0xC1, 0x51, 0xA1, 0x41, 0x31, 0x81,
    0x00, 0x10, 0xE3, 0x92, 0xB5, 0xD4, 0x77, 0x66, 0x89, 0x38, 0xAB, 0x4A, 0xCD, 0x5C, 0x2F, 0xFE,
    0x08, 0x5F, 0x3E, 0xB0, 0x1C, 0xC2, 0x83, 0xDD, 0xE8, 0xF6, 0x47, 0x79, 0x95, 0x2B, 0xAA, 0x64,
    0x0F, 0x48, 0xD0, 0x29, 0xA3, 0x1A, 0xF2, 0xBB, 0x65, 0xCC, 0xE4, 0x3D, 0x57, 0x7E, 0x86, 0x9F,
    0x0C, 0x2A, 0xF4, 0x1F, 0x5B, 0x90, 0xEE, 0xC5, 0x36, 0x6D, 0x73, 0x88, 0xBC, 0xA7, 0x49, 0xD2,
    0x0A, 0x3C, 0x18, 0x85, 0xE0, 0x4D, 0x99, 0xA4, 0xB3, 0x5E, 0xDA, 0xC7, 0x72, 0xFF, 0x6B, 0x26,
    0x06, 0x76, 0xCF, 0xA8, 0x4E, 0x59, 0x60, 0x17, 0xDC, 0x9B, 0x32, 0xF5, 0x23, 0x84, 0xED, 0xBA,
    0x07, 0x67, 0x2D, 0x3B, 0xFA, 0x8C, 0x16, 0x70, 0x54, 0xA2, 0x98, 0xBE, 0xEF, 0xD9, 0xC3, 0x45,
    0x0E, 0xA9, 0x62, 0x5A, 0x27, 0xBF, 0x34, 0x9C, 0xFD, 0xD5, 0x8E, 0xE6, 0x1B, 0x43, 0x78, 0xC0,
    0x03, 0xB2, 0x87, 0xC4, 0x9D, 0x6E, 0x4B, 0xF8, 0x7A, 0xE9, 0x2C, 0xAF, 0xD6, 0x15, 0x50, 0x33,
    0x0D, 0xFB, 0x56, 0xEC, 0x3F, 0x75, 0xB8, 0x42, 0x1E, 0x24, 0xC9, 0x93, 0x80, 0x6A, 0xD7, 0xAD,
    0x04, 0xE5, 0xB9, 0x7D, 0x82, 0xA6, 0xCA, 0x2E, 0x97, 0x13, 0x6F, 0xDB, 0x44, 0x30, 0xFC, 0x58,
    0x0B, 0x8D, 0x9A, 0x46, 0x74, 0x28, 0xDF, 0x53, 0xCB, 0xB7, 0xF0, 0x6C, 0xAE, 0xE2, 0x35, 0x19,
    0x05, 0x94, 0x7B, 0xDE, 0xC6, 0xF3, 0xAC, 0x39, 0x4F, 0x8A, 0x55, 0x20, 0x68, 0xBD, 0x12, 0xE7,
    0x02, 0xD3, 0xA5, 0xF7, 0x69, 0xEB, 0x5D, 0x8F, 0x22, 0x40, 0xB6, 0x14, 0x3A, 0xC8, 0x9E, 0x7C,
    0x09, 0xCE, 0x4C, 0x63, 0xD8, 0x37, 0x25, 0xEA, 0xA0, 0x7F, 0x1D, 0x52, 0xF9, 0x96, 0xB4, 0x8B,
};

// The SIMD backends check their S-boxes against sbox in their self-tests,
// so this ties all of them to the specification.
TEST(Mkv128, SboxMatchesSpecTable) {
    for (unsigned x = 0; x < 256; ++x)
        EXPECT_EQ(detail::sbox(static_cast<Byte>(x)), spec_sbox[x])
            << "S-box output for input byte " << x << " differs from Table 1";
}

TEST(Mkv128, InverseSboxInvertsSbox) {
    for (unsigned x = 0; x < 256; ++x) {
        EXPECT_EQ(detail::inverse_sbox(detail::sbox(static_cast<Byte>(x))), x) << "byte " << x;
        EXPECT_EQ(detail::sbox(detail::inverse_sbox(static_cast<Byte>(x))), x) << "byte " << x;
    }
}

TEST(Mkv128, PortableInverseBlockMatchesTcvnA13) {
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::portable_double_round);
    detail::portable_prepare(keys);
    const auto plaintext =
        detail::portable_inverse_block(keys.data(), hex_array<16>(tcvn::a13_ciphertext));
    EXPECT_TRUE(std::ranges::equal(plaintext, hex_array<16>(tcvn::a13_plaintext)));
}

// Decryption of the encryption of varied blocks, singly and in pairs, under
// varied keys.
TEST(Mkv128, PortableInverseUndoesEncryption) {
    for (unsigned k = 0; k < 8; ++k) {
        Key256 key;
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(37 * k + 11 * i + (i * i >> 3));
        detail::Schedule keys;
        detail::expand(key, keys, detail::portable_double_round);
        detail::portable_prepare(keys);
        for (unsigned n = 0; n < 16; ++n) {
            Block in[2];
            for (unsigned i = 0; i < 16; ++i) {
                in[0][i] = static_cast<Byte>(n * 29 + i * 7 + k);
                in[1][i] = static_cast<Byte>(n == 0 ? 0 : n == 1 ? 0xff : in[0][i] * 3 + 1);
            }
            Block encrypted[2], decrypted[2];
            for (unsigned b = 0; b < 2; ++b)
                encrypted[b] = detail::portable_block(keys.data(), in[b]);
            detail::portable_inverse_pair(keys.data(), encrypted, decrypted);
            for (unsigned b = 0; b < 2; ++b) {
                EXPECT_EQ(detail::portable_inverse_block(keys.data(), encrypted[b]), in[b])
                    << "single block " << n << "." << b << ", key " << k;
                EXPECT_EQ(decrypted[b], in[b])
                    << "pair lane " << b << ", block " << n << ", key " << k;
            }
        }
    }
}

// The inverse batch of four against single blocks, including the TCVN
// ciphertext in every lane, the all-zero and all-one blocks.
TEST(Mkv128, PortableInverseQuadMatchesSingleBlocks) {
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::portable_double_round);
    detail::portable_prepare(keys);
    alignas(64) std::uint32_t wide[detail::portable_quad_key_words];
    detail::portable_quad_keys(keys.data(), wide);
    for (unsigned n = 0; n < 8; ++n) {
        Block in[4], quad[4];
        for (unsigned b = 0; b < 4; ++b)
            for (unsigned i = 0; i < 16; ++i)
                in[b][i] = static_cast<Byte>(n == 0 ? 0 : n == 1 ? 0xff : 41 * n + 13 * b + 3 * i);
        if (n == 2)
            for (auto& block : in)
                block = hex_array<16>(tcvn::a13_ciphertext);
        detail::portable_inverse_quad(wide, in, quad);
        for (unsigned b = 0; b < 4; ++b)
            EXPECT_EQ(quad[b], detail::portable_inverse_block(keys.data(), in[b]))
                << "quad lane " << b << ", set " << n;
        if (n == 2)
            EXPECT_EQ(quad[3], hex_array<16>(tcvn::a13_plaintext)) << "TCVN ciphertext";
    }
}

// The pair and quad batches against single blocks, including the TCVN
// vector in every lane and counter blocks that wrap.
TEST(Mkv128, PortableBatchesMatchSingleBlocks) {
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::portable_double_round);
    detail::portable_prepare(keys);
    alignas(64) std::uint32_t wide[detail::portable_quad_key_words];
    detail::portable_quad_keys(keys.data(), wide);
    const detail::Iv96 nonce{0x5a, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    for (std::uint32_t first : {0u, 0x00fffffeu, 0xfffffffdu, 0xfffffffeu}) {
        Block in[4], quad[4], pair[2];
        for (std::uint32_t b = 0; b < 4; ++b)
            in[b] = first ? detail::counter_block(nonce, first + b)
                          : hex_array<16>(tcvn::a13_plaintext);
        detail::portable_quad(wide, in, quad);
        detail::portable_pair(keys.data(), in + 1, pair);
        for (unsigned b = 0; b < 4; ++b)
            EXPECT_EQ(quad[b], detail::portable_block(keys.data(), in[b]))
                << "quad lane " << b << ", first counter " << first;
        for (unsigned b = 0; b < 2; ++b)
            EXPECT_EQ(pair[b], detail::portable_block(keys.data(), in[1 + b]))
                << "pair lane " << b << ", first counter " << first;
    }
}

} // namespace
} // namespace mkv::test
