// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include <mkv/secure_zero.hpp>

#include <gtest/gtest.h>

#include <array>

namespace mkv::test {
namespace {

TEST(SecureZero, ZeroesExactlyTheGivenBytes) {
    std::array<Byte, 40> bytes;
    bytes.fill(0xa5);
    secure_zero(std::span(bytes).subspan(3, 33));
    for (unsigned i = 0; i < bytes.size(); ++i)
        EXPECT_EQ(bytes[i], (i >= 3 && i < 36) ? 0 : 0xa5) << "byte " << i;
    secure_zero({});
}

} // namespace
} // namespace mkv::test
