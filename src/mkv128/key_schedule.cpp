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

void expand(const Key256& key, Block* schedule, DoubleRound double_round) noexcept {
    auto derive = [double_round](Block value, Block constant, unsigned index) {
        constant.back() ^= static_cast<Byte>(index);
        return double_round(&constant, value);
    };
    Block first, master_right;
    std::copy_n(key.begin(), 16, first.begin());
    std::copy_n(key.begin() + 16, 16, master_right.begin());
    Block older = first;
    Block newer = derive(master_right, right_constant, 2);
    for (unsigned i = 0; i < 9; ++i) {
        schedule[2 * i] = first;
        schedule[2 * i + 1] = newer;
        first = xor_block(derive(older, left_constant, 2 * i + 1), newer);
        if (i != 8) {
            older = newer;
            newer = derive(first, right_constant, 2 * i + 4);
        }
    }
    schedule[18] = first;
}
} // namespace mkv::detail
