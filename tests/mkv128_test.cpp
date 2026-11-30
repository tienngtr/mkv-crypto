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
