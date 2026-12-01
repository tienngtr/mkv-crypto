// SPDX-License-Identifier: MIT
#include "mkv128/mkv128.hpp"
#include "support.hpp"
#include "tcvn_vectors.hpp"

#include <gtest/gtest.h>

namespace mkv::test {
namespace {

TEST(Mkv128, PortableKeyScheduleMatchesTcvnA13) {
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::portable_twice);
    for (unsigned i = 0; i < detail::round_keys; ++i)
        EXPECT_TRUE(std::ranges::equal(keys[i], hex_array<16>(tcvn::a13_round_keys[i])))
            << "round key " << i;
}

TEST(Mkv128, PortableBlockMatchesTcvnA13) {
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::portable_twice);
    detail::portable_prepare(keys);
    const auto ciphertext = detail::portable_block(keys.data(), hex_array<16>(tcvn::a13_plaintext));
    EXPECT_TRUE(std::ranges::equal(ciphertext, hex_array<16>(tcvn::a13_ciphertext)));
}

TEST(Mkv128, InverseBoxInvertsBox) {
    for (unsigned x = 0; x < 256; ++x) {
        EXPECT_EQ(detail::inverse_box(detail::box(static_cast<Byte>(x))), x) << "byte " << x;
        EXPECT_EQ(detail::box(detail::inverse_box(static_cast<Byte>(x))), x) << "byte " << x;
    }
}

TEST(Mkv128, PortableInverseBlockMatchesTcvnA13) {
    detail::Schedule keys;
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::portable_twice);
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
        detail::expand(key, keys, detail::portable_twice);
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
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::portable_twice);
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
    detail::expand(hex_array<32>(tcvn::a13_key), keys, detail::portable_twice);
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
