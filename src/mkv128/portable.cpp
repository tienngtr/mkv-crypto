// SPDX-License-Identifier: MIT
#include "mkv128/mkv128.hpp"

namespace mkv::detail {
namespace {

Block round(Block input, const Block& first, const Block& second) noexcept {
    Block words;
    for (unsigned word = 0; word < 4; ++word) {
        Byte x[4];
        for (unsigned i = 0; i < 4; ++i) {
            unsigned index = 4 * word + ((word + i) & 3);
            x[i] = box(input[index] ^ first[index]);
        }
        for (unsigned step = 0; step < 4; ++step) {
            unsigned feedback = x[1] ^ x[3];
            unsigned twice = (feedback << 1) ^ (0x2bu & (0u - (feedback >> 7)));
            Byte next = static_cast<Byte>(x[0] ^ x[2] ^ x[3] ^ twice);
            x[0] = x[1];
            x[1] = x[2];
            x[2] = x[3];
            x[3] = next;
        }
        for (unsigned i = 0; i < 4; ++i)
            words[4 * word + i] = box(x[i] ^ second[4 * word + i]);
    }
    for (unsigned i = 0; i < 4; ++i) {
        Byte sum = words[i] ^ words[i + 4] ^ words[i + 8] ^ words[i + 12];
        for (unsigned j = i; j < 16; j += 4)
            words[j] ^= sum;
    }
    return words;
}

} // namespace

void portable_twice(const Block* first, Block* states) noexcept {
    for (unsigned i = 0; i < 2; ++i)
        states[i] = round(round(states[i], first[i], Block{}), Block{}, Block{});
}

Block portable_block(const Block* schedule, Block state) noexcept {
    for (unsigned i = 0; i < 18; i += 2)
        state = round(state, schedule[i], schedule[i + 1]);
    return xor_block(state, schedule[18]);
}

} // namespace mkv::detail
