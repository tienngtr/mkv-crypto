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

} // namespace
} // namespace mkv::test
