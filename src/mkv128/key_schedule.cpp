// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include "mkv128/mkv128.hpp"

#include <algorithm>

namespace mkv::detail {
namespace {

constexpr Block left_constant{0x93, 0x02, 0xee, 0x91, 0x1a, 0x2a, 0xd9, 0x8c,
                              0xad, 0x13, 0xe7, 0x94, 0x8a, 0xd8, 0xb3, 0xb2};
constexpr Block right_constant{0xd4, 0xda, 0x00, 0xf3, 0x3f, 0x11, 0xfd, 0x88,
                               0x22, 0x16, 0x6b, 0xb9, 0xcd, 0x18, 0x7c, 0x55};

} // namespace

// The derivations form two chains: each round key pair needs the left
// constant applied to the previous right key and the right constant applied
// to the new left key. Both inputs of a step are known together, so every
// call of double_round computes one derivation of each.
void expand(std::span<const Byte, 32> key, Schedule& schedule, DoubleRound double_round) noexcept {
    auto constant = [](Block value, unsigned index) {
        value.back() ^= static_cast<Byte>(index);
        return value;
    };
    Block first, master_right;
    std::copy_n(key.begin(), 16, first.begin());
    std::copy_n(key.begin() + 16, 16, master_right.begin());
    // states[0] becomes the next right key, states[1] the left derivation
    // that the next left key adds to it.
    Block constants[2] = {constant(right_constant, 2), constant(left_constant, 1)};
    Block states[2] = {master_right, first};
    double_round(constants, states);
    for (unsigned i = 0; i < 9; ++i) {
        const auto newer = states[0];
        schedule[2 * i] = first;
        schedule[2 * i + 1] = newer;
        first = xor_block(states[1], newer);
        if (i == 8)
            break;
        constants[0] = constant(right_constant, 2 * i + 4);
        constants[1] = constant(left_constant, 2 * i + 3);
        states[0] = first;
        states[1] = newer;
        double_round(constants, states);
    }
    schedule[18] = first;
}

} // namespace mkv::detail
