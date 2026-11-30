// SPDX-License-Identifier: MIT
// The portable block cipher. Each S-box layer is bitsliced: the block is
// transposed into four 32-bit planes, where plane b holds bit b of the low
// nibble of every byte in its low half and bit b of the high nibble in its
// high half. The GF(16) arithmetic of box then works on all 32 nibbles at
// once with AND and XOR only, so it is constant-time without tables or
// comparisons. The linear layers work on the block as four 32-bit words.

#include "mkv128/mkv128.hpp"

#include <array>
#include <bit>
#include <cstdint>
#include <cstring>

namespace mkv::detail {
namespace {

struct Planes {
    std::uint32_t bit[4];
};

constexpr Planes multiply(const Planes& a, const Planes& b) {
    const auto [a0, a1, a2, a3] = a.bit;
    const auto [b0, b1, b2, b3] = b.bit;
    const std::uint32_t c4 = (a1 & b3) ^ (a2 & b2) ^ (a3 & b1);
    const std::uint32_t c5 = (a2 & b3) ^ (a3 & b2);
    const std::uint32_t c6 = a3 & b3;
    // x^4 = x + 1, x^5 = x^2 + x and x^6 = x^3 + x^2.
    return {(a0 & b0) ^ c4, (a0 & b1) ^ (a1 & b0) ^ c4 ^ c5,
            (a0 & b2) ^ (a1 & b1) ^ (a2 & b0) ^ c5 ^ c6,
            (a0 & b3) ^ (a1 & b2) ^ (a2 & b1) ^ (a3 & b0) ^ c6};
}

// Squaring is linear in GF(16).
constexpr Planes square(const Planes& a) {
    return {a.bit[0] ^ a.bit[2], a.bit[2], a.bit[1] ^ a.bit[3], a.bit[3]};
}

// Swaps the low and high nibbles.
constexpr Planes swap_halves(const Planes& a) {
    return {std::rotl(a.bit[0], 16), std::rotl(a.bit[1], 16), std::rotl(a.bit[2], 16),
            std::rotl(a.bit[3], 16)};
}

// The low half of low with the high half of high.
constexpr Planes blend(const Planes& low, const Planes& high) {
    const auto one = [&](unsigned b) {
        return high.bit[b] ^ ((low.bit[b] ^ high.bit[b]) & 0xffffu);
    };
    return {one(0), one(1), one(2), one(3)};
}

// Transposes the 8x8 bit matrix in a word: byte k of the result holds bit k
// of every byte. It is its own inverse.
constexpr std::uint64_t transpose(std::uint64_t x) {
    std::uint64_t t = (x ^ (x >> 7)) & 0x00aa'00aa'00aa'00aau;
    x ^= t ^ (t << 7);
    t = (x ^ (x >> 14)) & 0x0000'cccc'0000'ccccu;
    x ^= t ^ (t << 14);
    t = (x ^ (x >> 28)) & 0x0000'0000'f0f0'f0f0u;
    return x ^ t ^ (t << 28);
}

constexpr std::uint64_t even_bytes = 0x00ff'00ff'00ff'00ffu;

// The block as four words; byte i of word w, bits 8i to 8i + 7, is byte
// 4w + i of the block.
using Words = std::array<std::uint32_t, 4>;

// Converts between that order and the native one.
void to_little_endian(Words& words) noexcept {
    if constexpr (std::endian::native == std::endian::big)
        for (auto& word : words)
            word =
                (word >> 24) | ((word >> 8) & 0xff00u) | ((word << 8) & 0xff'0000u) | (word << 24);
}

Words load(const Block& block) noexcept {
    Words words;
    std::memcpy(words.data(), block.data(), 16);
    to_little_endian(words);
    return words;
}

Block store(Words words) noexcept {
    to_little_endian(words);
    Block block;
    std::memcpy(block.data(), words.data(), 16);
    return block;
}

Planes to_planes(const Words& words) noexcept {
    const auto first = transpose(words[0] | (std::uint64_t(words[1]) << 32));
    const auto second = transpose(words[2] | (std::uint64_t(words[3]) << 32));
    // 16-bit units holding bits 0, 2, 4, 6 and 1, 3, 5, 7 of every byte.
    const auto even = (first & even_bytes) | ((second & even_bytes) << 8);
    const auto odd = ((first >> 8) & even_bytes) | (second & ~even_bytes);
    const auto pair = [](std::uint64_t units, unsigned unit) {
        return static_cast<std::uint32_t>(((units >> (16 * unit)) & 0xffffu) |
                                          ((units >> (16 * unit + 16)) & 0xffff'0000u));
    };
    return {pair(even, 0), pair(odd, 0), pair(even, 1), pair(odd, 1)};
}

Words from_planes(const Planes& planes) noexcept {
    const auto units = [](std::uint32_t low, std::uint32_t high) {
        return (low & 0xffffu) | (std::uint64_t(high & 0xffffu) << 16) |
               (std::uint64_t(low >> 16) << 32) | (std::uint64_t(high >> 16) << 48);
    };
    const auto even = units(planes.bit[0], planes.bit[2]);
    const auto odd = units(planes.bit[1], planes.bit[3]);
    const auto first = transpose((even & even_bytes) | ((odd & even_bytes) << 8));
    const auto second = transpose(((even >> 8) & even_bytes) | (odd & ~even_bytes));
    return {static_cast<std::uint32_t>(first), static_cast<std::uint32_t>(first >> 32),
            static_cast<std::uint32_t>(second), static_cast<std::uint32_t>(second >> 32)};
}

// box from mkv128.hpp on all 16 bytes: with h and l the high and low
// nibbles, the low nibble becomes h^11 l, or h^14 if l is 0, and the high
// nibble h^8 l^11, or l^14 if h is 0, plus 1.
Words box_layer(const Words& input) noexcept {
    const Planes x = to_planes(input);
    const auto p2 = square(x), p4 = square(p2), p8 = square(p4);
    // x^14 = (x^4 x^3)^2 is the inverse, and x^11 = (x^14)^4.
    const auto p14 = square(multiply(p4, multiply(p2, x)));
    const auto p11 = square(square(p14));
    const auto p11_swapped = swap_halves(p11);
    const auto product = multiply(blend(p11_swapped, p8), blend(x, p11_swapped));
    const auto p14_swapped = swap_halves(p14);
    const std::uint32_t zero = ~(x.bit[0] | x.bit[1] | x.bit[2] | x.bit[3]);
    const auto one = [&](unsigned b) { return product.bit[b] ^ (p14_swapped.bit[b] & zero); };
    return from_planes({one(0) ^ 0xffffu, one(1), one(2), one(3)});
}

// Written out, like blend and the end of box_layer, because GCC vectorized
// such four-word loops and then moved the words back to general registers.
constexpr Words xor_words(const Words& a, const Words& b) {
    return {a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]};
}

// Byte i of word w moves to byte w of word i.
void transpose_bytes(Words& w) noexcept {
    for (unsigned pair = 0; pair < 4; pair += 2) {
        const std::uint32_t t = ((w[pair] >> 8) ^ w[pair + 1]) & 0x00ff'00ffu;
        w[pair + 1] ^= t;
        w[pair] ^= t << 8;
    }
    for (unsigned pair = 0; pair < 2; ++pair) {
        const std::uint32_t t = ((w[pair] >> 16) ^ w[pair + 2]) & 0xffffu;
        w[pair + 2] ^= t;
        w[pair] ^= t << 16;
    }
}

Words round(Words state, const Block& first, const Block& second) noexcept {
    state = box_layer(xor_words(state, load(first)));
    // Word w starts from byte w, and after the transpose word i holds byte i
    // of each such word, so that the four steps run on all words at once.
    for (unsigned w = 1; w < 4; ++w)
        state[w] = std::rotr(state[w], 8 * w);
    transpose_bytes(state);
    for (unsigned step = 0; step < 4; ++step) {
        const std::uint32_t feedback = state[1] ^ state[3];
        const std::uint32_t top = (feedback >> 7) & 0x0101'0101u;
        const std::uint32_t twice =
            ((feedback & 0x7f7f'7f7fu) << 1) ^ (((top << 8) - top) & 0x2b2b'2b2bu);
        const std::uint32_t next = state[0] ^ state[2] ^ state[3] ^ twice;
        state = {state[1], state[2], state[3], next};
    }
    transpose_bytes(state);
    state = box_layer(xor_words(state, load(second)));
    const std::uint32_t sum = state[0] ^ state[1] ^ state[2] ^ state[3];
    return xor_words(state, {sum, sum, sum, sum});
}

} // namespace

void portable_twice(const Block* first, Block* states) noexcept {
    for (unsigned i = 0; i < 2; ++i)
        states[i] = store(round(round(load(states[i]), first[i], Block{}), Block{}, Block{}));
}

Block portable_block(const Block* schedule, Block block) noexcept {
    auto state = load(block);
    for (unsigned i = 0; i < 18; i += 2)
        state = round(state, schedule[i], schedule[i + 1]);
    return xor_block(store(state), schedule[18]);
}

} // namespace mkv::detail
