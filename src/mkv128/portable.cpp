// SPDX-License-Identifier: MIT
// The portable block cipher. Each S-box layer is bitsliced: the block is
// transposed into four 32-bit planes, where plane b holds bit b of the low
// nibble of every byte in its low half and bit b of the high nibble in its
// high half. The GF(16) arithmetic of box then works on all 32 nibbles at
// once with AND and XOR only, so it is constant-time without tables or
// comparisons. The linear layers work on the block as four 32-bit words.
// portable_pair runs two blocks in the halves of 64-bit words, which on
// 64-bit targets costs less than two single blocks. The state stays in
// planes across MixWords and the key before the next S-boxes, so the even
// round keys are stored in planes (portable_prepare).

#include "mkv128/mkv128.hpp"

#include <array>
#include <bit>
#include <concepts>
#include <cstdint>
#include <cstring>

namespace mkv::detail {
namespace {

// Lanes of one block (32 bits) or two (64 bits): block A in the low half.
template <class Lane>
concept LaneWord = std::same_as<Lane, std::uint32_t> || std::same_as<Lane, std::uint64_t>;

// A 32-bit pattern in every 32-bit half.
template <LaneWord Lane> constexpr Lane repeat(std::uint32_t pattern) {
    return static_cast<Lane>(pattern * static_cast<Lane>(0x1'0000'0001u));
}

// Rotates each 32-bit half right by 0 < shift < 32.
template <LaneWord Lane> constexpr Lane rotate_halves(Lane x, unsigned shift) {
    if constexpr (std::same_as<Lane, std::uint32_t>)
        return std::rotr(x, shift);
    else
        return ((x >> shift) & repeat<Lane>(~0u >> shift)) |
               ((x << (32 - shift)) & repeat<Lane>(~(~0u >> shift)));
}

template <LaneWord Lane> struct Planes {
    Lane bit[4];
};

template <LaneWord Lane>
constexpr Planes<Lane> multiply(const Planes<Lane>& a, const Planes<Lane>& b) {
    const auto [a0, a1, a2, a3] = a.bit;
    const auto [b0, b1, b2, b3] = b.bit;
    const Lane c4 = (a1 & b3) ^ (a2 & b2) ^ (a3 & b1);
    const Lane c5 = (a2 & b3) ^ (a3 & b2);
    const Lane c6 = a3 & b3;
    // x^4 = x + 1, x^5 = x^2 + x and x^6 = x^3 + x^2.
    return {
        (a0 & b0) ^ c4, (a0 & b1) ^ (a1 & b0) ^ c4 ^ c5,
        (a0 & b2) ^ (a1 & b1) ^ (a2 & b0) ^ c5 ^ c6,
        (a0 & b3) ^ (a1 & b2) ^ (a2 & b1) ^ (a3 & b0) ^ c6
    };
}

// x^14, the inverse (0 for 0), from the algebraic normal form of each bit:
// 10 ANDs and 20 XORs instead of the two multiplications of x^4 x^3.
template <LaneWord Lane> constexpr Planes<Lane> inverse(const Planes<Lane>& a) {
    const auto [a0, a1, a2, a3] = a.bit;
    const Lane p01 = a0 & a1, p02 = a0 & a2, p12 = a1 & a2, p03 = a0 & a3, p13 = a1 & a3;
    const Lane p23 = a2 & a3, p012 = p01 & a2, p123 = p12 & a3, p013 = p01 & a3, p023 = p02 & a3;
    const Lane a23 = a2 ^ a3, q = p02 ^ p12;
    return {
        a0 ^ a1 ^ a23 ^ q ^ p012 ^ p123,
        a3 ^ q ^ p01 ^ p13 ^ p013,
        a23 ^ p01 ^ p02 ^ p03 ^ p023,
        a1 ^ a23 ^ p03 ^ p13 ^ p23 ^ p123,
    };
}

// Squaring is linear in GF(16).
template <LaneWord Lane> constexpr Planes<Lane> square(const Planes<Lane>& a) {
    return {a.bit[0] ^ a.bit[2], a.bit[2], a.bit[1] ^ a.bit[3], a.bit[3]};
}

// Swaps the low and high nibbles.
template <LaneWord Lane> constexpr Planes<Lane> swap_halves(const Planes<Lane>& a) {
    return {
        rotate_halves(a.bit[0], 16), rotate_halves(a.bit[1], 16), rotate_halves(a.bit[2], 16),
        rotate_halves(a.bit[3], 16)
    };
}

// The low nibbles of low with the high nibbles of high.
template <LaneWord Lane>
constexpr Planes<Lane> blend(const Planes<Lane>& low, const Planes<Lane>& high) {
    constexpr auto mask = repeat<Lane>(0xffffu);
    const auto one = [&](unsigned b) { return high.bit[b] ^ ((low.bit[b] ^ high.bit[b]) & mask); };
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
// 4w + i of the block. With 64-bit words, the high halves hold a second
// block.
template <LaneWord Lane> using Words = std::array<Lane, 4>;

// Converts between that order and the native one.
void to_little_endian(Words<std::uint32_t>& words) noexcept {
    if constexpr (std::endian::native == std::endian::big)
        for (auto& word : words)
            word =
                (word >> 24) | ((word >> 8) & 0xff00u) | ((word << 8) & 0xff'0000u) | (word << 24);
}

Words<std::uint32_t> load(const Block& block) noexcept {
    Words<std::uint32_t> words;
    std::memcpy(words.data(), block.data(), 16);
    to_little_endian(words);
    return words;
}

Block store(Words<std::uint32_t> words) noexcept {
    to_little_endian(words);
    Block block;
    std::memcpy(block.data(), words.data(), 16);
    return block;
}

Words<std::uint64_t> combine(const Words<std::uint32_t>& a,
                             const Words<std::uint32_t>& b) noexcept {
    return {
        a[0] | (std::uint64_t(b[0]) << 32), a[1] | (std::uint64_t(b[1]) << 32),
        a[2] | (std::uint64_t(b[2]) << 32), a[3] | (std::uint64_t(b[3]) << 32)
    };
}

Words<std::uint32_t> half(const Words<std::uint64_t>& words, unsigned which) noexcept {
    const unsigned shift = 32 * which;
    return {
        std::uint32_t(words[0] >> shift), std::uint32_t(words[1] >> shift),
        std::uint32_t(words[2] >> shift), std::uint32_t(words[3] >> shift)
    };
}

Planes<std::uint32_t> to_planes(const Words<std::uint32_t>& words) noexcept {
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

Words<std::uint32_t> from_planes(const Planes<std::uint32_t>& planes) noexcept {
    const auto units = [](std::uint32_t low, std::uint32_t high) {
        return (low & 0xffffu) | (std::uint64_t(high & 0xffffu) << 16) |
               (std::uint64_t(low >> 16) << 32) | (std::uint64_t(high >> 16) << 48);
    };
    const auto even = units(planes.bit[0], planes.bit[2]);
    const auto odd = units(planes.bit[1], planes.bit[3]);
    const auto first = transpose((even & even_bytes) | ((odd & even_bytes) << 8));
    const auto second = transpose(((even >> 8) & even_bytes) | (odd & ~even_bytes));
    return {
        static_cast<std::uint32_t>(first), static_cast<std::uint32_t>(first >> 32),
        static_cast<std::uint32_t>(second), static_cast<std::uint32_t>(second >> 32)
    };
}

Planes<std::uint64_t> to_planes(const Words<std::uint64_t>& words) noexcept {
    const auto a = to_planes(half(words, 0)), b = to_planes(half(words, 1));
    const auto one = [&](unsigned i) { return a.bit[i] | (std::uint64_t(b.bit[i]) << 32); };
    return {one(0), one(1), one(2), one(3)};
}

Words<std::uint64_t> from_planes(const Planes<std::uint64_t>& planes) noexcept {
    const auto one = [&](unsigned which) {
        const unsigned shift = 32 * which;
        return from_planes(Planes<std::uint32_t>{
            std::uint32_t(planes.bit[0] >> shift), std::uint32_t(planes.bit[1] >> shift),
            std::uint32_t(planes.bit[2] >> shift), std::uint32_t(planes.bit[3] >> shift)
        });
    };
    return combine(one(0), one(1));
}

// box from mkv128.hpp on all 16 bytes of each block: with h and l the high
// and low nibbles, the low nibble becomes h^11 l, or h^14 if l is 0, and
// the high nibble h^8 l^11, or l^14 if h is 0, plus 1.
template <LaneWord Lane> Planes<Lane> box(const Planes<Lane>& x) noexcept {
    const auto p8 = square(square(square(x)));
    // x^11 = (x^14)^4.
    const auto p14 = inverse(x);
    const auto p11 = square(square(p14));
    const auto p11_swapped = swap_halves(p11);
    const auto product = multiply(blend(p11_swapped, p8), blend(x, p11_swapped));
    const auto p14_swapped = swap_halves(p14);
    const Lane zero = ~(x.bit[0] | x.bit[1] | x.bit[2] | x.bit[3]);
    const auto one = [&](unsigned b) { return product.bit[b] ^ (p14_swapped.bit[b] & zero); };
    return {one(0) ^ repeat<Lane>(0xffffu), one(1), one(2), one(3)};
}

// MixWords in planes, where lane j of each 16-bit half is byte j of the
// block: byte j gets the XOR of bytes j mod 4, j mod 4 + 4, + 8 and + 12.
template <LaneWord Lane> Planes<Lane> mix_words(const Planes<Lane>& x) noexcept {
    const auto one = [&](unsigned b) {
        Lane sum = x.bit[b] ^ (x.bit[b] >> 8);
        sum = (sum ^ (sum >> 4)) & repeat<Lane>(0x000f'000fu);
        sum ^= sum << 4;
        return x.bit[b] ^ sum ^ (sum << 8);
    };
    return {one(0), one(1), one(2), one(3)};
}

template <LaneWord Lane>
constexpr Planes<Lane> xor_planes(const Planes<Lane>& a, const Planes<Lane>& b) {
    return {a.bit[0] ^ b.bit[0], a.bit[1] ^ b.bit[1], a.bit[2] ^ b.bit[2], a.bit[3] ^ b.bit[3]};
}

// Written out, like blend and the end of box, because GCC vectorized
// such four-word loops and then moved the words back to general registers.
template <LaneWord Lane>
constexpr Words<Lane> xor_words(const Words<Lane>& a, const Words<Lane>& b) {
    return {a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]};
}

// Byte i of word w moves to byte w of word i, in each block.
template <LaneWord Lane> void transpose_bytes(Words<Lane>& w) noexcept {
    for (unsigned pair = 0; pair < 4; pair += 2) {
        const Lane t = ((w[pair] >> 8) ^ w[pair + 1]) & repeat<Lane>(0x00ff'00ffu);
        w[pair + 1] ^= t;
        w[pair] ^= t << 8;
    }
    for (unsigned pair = 0; pair < 2; ++pair) {
        const Lane t = ((w[pair] >> 16) ^ w[pair + 2]) & repeat<Lane>(0xffffu);
        w[pair + 2] ^= t;
        w[pair] ^= t << 16;
    }
}

// A round on planes, with the first key in planes and the second in words.
// The state stays in planes from MixWords to the next round's S-boxes, so
// that only the LFSR steps need the words.
template <LaneWord Lane>
Planes<Lane> round(const Planes<Lane>& state, const Planes<Lane>& first,
                   const Words<Lane>& second) noexcept {
    auto words = from_planes(box(xor_planes(state, first)));
    // Word w starts from byte w, and after the transpose word i holds byte i
    // of each such word, so that the four steps run on all words at once.
    for (unsigned w = 1; w < 4; ++w)
        words[w] = rotate_halves(words[w], 8 * w);
    transpose_bytes(words);
    for (unsigned step = 0; step < 4; ++step) {
        const Lane feedback = words[1] ^ words[3];
        const Lane top = (feedback >> 7) & repeat<Lane>(0x0101'0101u);
        const Lane twice = ((feedback & repeat<Lane>(0x7f7f'7f7fu)) << 1) ^
                           (((top << 8) - top) & repeat<Lane>(0x2b2b'2b2bu));
        const Lane next = words[0] ^ words[2] ^ words[3] ^ twice;
        words = {words[1], words[2], words[3], next};
    }
    transpose_bytes(words);
    return mix_words(box(to_planes(xor_words(words, second))));
}

// Round keys 0, 2, ..., 16 in planes, as portable_prepare stores them.
Planes<std::uint32_t> key_planes(const Block& key) noexcept {
    Planes<std::uint32_t> planes;
    std::memcpy(planes.bit, key.data(), 16);
    return planes;
}

// The same key for both blocks.
Planes<std::uint64_t> both(const Planes<std::uint32_t>& key) noexcept {
    const auto one = [&](unsigned b) { return key.bit[b] | (std::uint64_t(key.bit[b]) << 32); };
    return {one(0), one(1), one(2), one(3)};
}

Words<std::uint64_t> both(const Block& key) noexcept {
    const auto words = load(key);
    return combine(words, words);
}

} // namespace

void portable_twice(const Block* first, Block* states) noexcept {
    constexpr Words<std::uint64_t> zero_words{};
    constexpr Planes<std::uint64_t> zero_planes{};
    const auto keys = to_planes(combine(load(first[0]), load(first[1])));
    auto state = to_planes(combine(load(states[0]), load(states[1])));
    state = round(round(state, keys, zero_words), zero_planes, zero_words);
    const auto words = from_planes(state);
    states[0] = store(half(words, 0));
    states[1] = store(half(words, 1));
}

void portable_prepare(Schedule& keys) noexcept {
    for (unsigned i = 0; i < 18; i += 2) {
        const auto planes = to_planes(load(keys[i]));
        std::memcpy(keys[i].data(), planes.bit, 16);
    }
}

Block portable_block(const Block* schedule, Block block) noexcept {
    auto state = to_planes(load(block));
    for (unsigned i = 0; i < 18; i += 2)
        state = round(state, key_planes(schedule[i]), load(schedule[i + 1]));
    return xor_block(store(from_planes(state)), schedule[18]);
}

void portable_pair(const Block* schedule, const Block* in, Block* out) noexcept {
    auto state = to_planes(combine(load(in[0]), load(in[1])));
    for (unsigned i = 0; i < 18; i += 2)
        state = round(state, both(key_planes(schedule[i])), both(schedule[i + 1]));
    const auto words = from_planes(state);
    out[0] = xor_block(store(half(words, 0)), schedule[18]);
    out[1] = xor_block(store(half(words, 1)), schedule[18]);
}

} // namespace mkv::detail
