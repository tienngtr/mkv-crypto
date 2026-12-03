// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_TESTS_ARCH_GHASH_CHECK_HPP_t5Qm2C
#define INCLUDED_TESTS_ARCH_GHASH_CHECK_HPP_t5Qm2C
// Checks a carryless-multiply GHASH against the portable one on every block
// count up to five groups of eight, each split into two calls so that the
// state carries over between them.
#include "gcm/ghash.hpp"
#include "support.hpp"

#include <gtest/gtest.h>

#include <array>

namespace mkv::test {

template <class Powers, class Hash>
void expect_ghash_matches_portable(const char* label, Powers powers_function, Hash hash) {
    static std::array<Byte, 16 * 40> data;
    for (unsigned i = 0; i < data.size(); ++i)
        data[i] = static_cast<Byte>(i * 97 + (i >> 3));
    std::array<Block, 8> powers{}, h{};
    for (unsigned i = 0; i < 16; ++i)
        h[0][i] = powers[0][i] = static_cast<Byte>(0x91 + 37 * i);
    powers_function(powers.data());
    for (unsigned blocks = 0; blocks <= 40; ++blocks) {
        Block start{};
        for (unsigned i = 0; i < 16; ++i)
            start[i] = static_cast<Byte>(blocks + 5 * i);
        auto expected = start, got = start;
        detail::portable_ghash(expected, h.data(), data.data(), blocks);
        const unsigned first = blocks / 3;
        hash(got, powers.data(), data.data(), first);
        hash(got, powers.data(), data.data() + 16 * first, blocks - first);
        EXPECT_TRUE(std::ranges::equal(got, expected)) << label << ", " << blocks << " blocks";
    }
}

} // namespace mkv::test

#endif // INCLUDED_TESTS_ARCH_GHASH_CHECK_HPP_t5Qm2C
