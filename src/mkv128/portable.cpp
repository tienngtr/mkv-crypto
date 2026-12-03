// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The portable block cipher. Each S-box layer is bitsliced (Biham's
// technique, which turns table lookups into fixed logic): the block is
// transposed into four 32-bit planes, where plane b holds bit b of the low
// nibble of every byte in its low half and bit b of the high nibble in its
// high half. The GF(16) arithmetic of sbox then works on all 32 nibbles at
// once with AND and XOR only, so it is constant-time without tables or
// comparisons. The linear layers work on the block as four 32-bit words.
// portable_pair runs two blocks in the halves of 64-bit words, which on
// 64-bit targets costs less than two single blocks. The state stays in
// planes across XWords and the key before the next S-boxes, so the even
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

// sbox from mkv128.hpp on all 16 bytes of each block: with h and l the high
// and low nibbles, the low nibble becomes h^11 l, or h^14 if l is 0, and
// the high nibble h^8 l^11, or l^14 if h is 0, plus 1.
template <LaneWord Lane> Planes<Lane> sbox(const Planes<Lane>& x) noexcept {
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

// inverse_sbox from mkv128.hpp on all 16 bytes of each block: with H and L
// the high and low nibbles after removing the constant, the high nibble
// becomes L^7 H^13, or L^14 if H is 0, and the low nibble L^14 H^7, or H^14
// if L is 0. With i = (H^14, L^14), L^7 = (L^14)^8 and H^13 = (H^14)^2.
template <LaneWord Lane> Planes<Lane> inverse_sbox(Planes<Lane> y) noexcept {
    y.bit[0] ^= repeat<Lane>(0xffffu);
    const auto i = inverse(y);
    const auto i_swapped = swap_halves(i);
    const auto product = multiply(blend(i, square(i)), square(square(square(i_swapped))));
    const Lane zero = ~(y.bit[0] | y.bit[1] | y.bit[2] | y.bit[3]);
    const auto one = [&](unsigned b) { return product.bit[b] ^ (i_swapped.bit[b] & zero); };
    return {one(0), one(1), one(2), one(3)};
}

// XWords in planes, where lane j of each 16-bit half is byte j of the
// block: byte j gets the XOR of bytes j mod 4, j mod 4 + 4, + 8 and + 12.
template <LaneWord Lane> Planes<Lane> xwords(const Planes<Lane>& x) noexcept {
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

// Written out, like blend and the end of sbox, because GCC vectorized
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

// xtime: doubles every byte modulo x^8 + x^5 + x^3 + x + 1 (0x2b).
template <LaneWord Lane> Lane xtime(Lane x) noexcept {
    const Lane top = (x >> 7) & repeat<Lane>(0x0101'0101u);
    return ((x & repeat<Lane>(0x7f7f'7f7fu)) << 1) ^
           (((top << 8) - top) & repeat<Lane>(0x2b2b'2b2bu));
}

// A round (§2.2.5) on planes, with the first key in planes and the second
// in words. MixWords rotates the words and runs its four LFSR steps on
// words.
// The state stays in planes from XWords to the next round's S-boxes, so
// that only the LFSR steps need the words.
template <LaneWord Lane>
Planes<Lane> round(const Planes<Lane>& state, const Planes<Lane>& first,
                   const Words<Lane>& second) noexcept {
    auto words = from_planes(sbox(xor_planes(state, first)));
    // Word w starts from byte w, and after the transpose word i holds byte i
    // of each such word, so that the four steps run on all words at once.
    for (unsigned w = 1; w < 4; ++w)
        words[w] = rotate_halves(words[w], 8 * w);
    transpose_bytes(words);
    for (unsigned step = 0; step < 4; ++step) {
        const Lane next = words[0] ^ words[2] ^ words[3] ^ xtime(words[1] ^ words[3]);
        words = {words[1], words[2], words[3], next};
    }
    transpose_bytes(words);
    return xwords(sbox(to_planes(xor_words(words, second))));
}

// The inverse of round with the same keys. XWords in planes is its own
// inverse, and each LFSR step runs backwards: from (s1, s2, s3, next) the
// dropped s0 is next ^ s2 ^ s3 ^ 2 (s1 ^ s3).
template <LaneWord Lane>
Planes<Lane> inverse_round(const Planes<Lane>& state, const Planes<Lane>& first,
                           const Words<Lane>& second) noexcept {
    auto words = xor_words(from_planes(inverse_sbox(xwords(state))), second);
    transpose_bytes(words);
    for (unsigned step = 0; step < 4; ++step) {
        const Lane dropped = words[3] ^ words[1] ^ words[2] ^ xtime(words[0] ^ words[2]);
        words = {dropped, words[0], words[1], words[2]};
    }
    transpose_bytes(words);
    for (unsigned w = 1; w < 4; ++w)
        words[w] = rotate_halves(words[w], 32 - 8 * w);
    return xor_planes(inverse_sbox(to_planes(words)), first);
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

// Four blocks bitsliced for every round, as BearSSL's aes_ct64 does for
// AES: bit k of every byte in
// bit[k]. Lane 16 j + 4 w + b holds byte j of word w of block b, so that
// the bytes j of all words form 16-lane segments, the LFSR registers.
struct Bytes8 {
    std::uint64_t bit[8];
};

Bytes8 xor_bytes8(const Bytes8& a, const Bytes8& b) noexcept {
    Bytes8 result;
    for (unsigned k = 0; k < 8; ++k)
        result.bit[k] = a.bit[k] ^ b.bit[k];
    return result;
}

// sbox on all 64 bytes: the low nibbles are planes 0 to 3, the high ones 4
// to 7, so no halves need swapping.
Bytes8 sbox(const Bytes8& x) noexcept {
    const Planes<std::uint64_t> low{x.bit[0], x.bit[1], x.bit[2], x.bit[3]};
    const Planes<std::uint64_t> high{x.bit[4], x.bit[5], x.bit[6], x.bit[7]};
    const auto low14 = inverse(low), high14 = inverse(high);
    const auto low_product = multiply(square(square(high14)), low);
    const auto high_product = multiply(square(square(square(high))), square(square(low14)));
    const std::uint64_t low_zero = ~(low.bit[0] | low.bit[1] | low.bit[2] | low.bit[3]);
    const std::uint64_t high_zero = ~(high.bit[0] | high.bit[1] | high.bit[2] | high.bit[3]);
    Bytes8 result;
    for (unsigned b = 0; b < 4; ++b) {
        result.bit[b] = low_product.bit[b] ^ (high14.bit[b] & low_zero);
        result.bit[4 + b] = high_product.bit[b] ^ (low14.bit[b] & high_zero);
    }
    result.bit[0] = ~result.bit[0];
    return result;
}

// inverse_sbox on all 64 bytes, as the Planes version does with the halves.
Bytes8 inverse_sbox(Bytes8 y) noexcept {
    y.bit[0] = ~y.bit[0];
    const Planes<std::uint64_t> low{y.bit[0], y.bit[1], y.bit[2], y.bit[3]};
    const Planes<std::uint64_t> high{y.bit[4], y.bit[5], y.bit[6], y.bit[7]};
    const auto low14 = inverse(low), high14 = inverse(high);
    const auto low_product = multiply(low14, square(square(square(high14))));
    const auto high_product = multiply(square(square(square(low14))), square(high14));
    const std::uint64_t low_zero = ~(low.bit[0] | low.bit[1] | low.bit[2] | low.bit[3]);
    const std::uint64_t high_zero = ~(high.bit[0] | high.bit[1] | high.bit[2] | high.bit[3]);
    Bytes8 result;
    for (unsigned b = 0; b < 4; ++b) {
        result.bit[b] = low_product.bit[b] ^ (high14.bit[b] & low_zero);
        result.bit[4 + b] = high_product.bit[b] ^ (low14.bit[b] & high_zero);
    }
    return result;
}

// Byte (w + i) mod 4 of word w moves to segment i: the four lanes of word w
// rotate down by w segments.
std::uint64_t gather_words(std::uint64_t x) noexcept {
    constexpr std::uint64_t word0 = 0x000f'000f'000f'000fu;
    return (x & word0) | std::rotr(x & (word0 << 4), 16) | std::rotr(x & (word0 << 8), 32) |
           std::rotr(x & (word0 << 12), 48);
}

// The inverse of gather_words. Each mask repeats every 16 lanes, so it is
// the same after the rotation.
std::uint64_t scatter_words(std::uint64_t x) noexcept {
    constexpr std::uint64_t word0 = 0x000f'000f'000f'000fu;
    return (x & word0) | std::rotl(x & (word0 << 4), 16) | std::rotl(x & (word0 << 8), 32) |
           std::rotl(x & (word0 << 12), 48);
}

// One LFSR step on all words: segments s0 to s3 become s1, s2, s3 and
// s0 ^ s2 ^ s3 ^ 2 (s1 ^ s3). Doubling modulo x^8 + x^5 + x^3 + x + 1 moves
// plane k to k + 1 and adds plane 7 to planes 0, 1, 3 and 5.
void lfsr_step(Bytes8& x) noexcept {
    std::uint64_t f[8];
    for (unsigned k = 0; k < 8; ++k)
        f[k] = x.bit[k] ^ (x.bit[k] >> 32);
    const std::uint64_t doubled[8] = {f[7], f[0] ^ f[7], f[1], f[2] ^ f[7],
                                      f[3], f[4] ^ f[7], f[5], f[6]};
    for (unsigned k = 0; k < 8; ++k) {
        const std::uint64_t next = f[k] ^ (x.bit[k] >> 48) ^ (doubled[k] >> 16);
        x.bit[k] = (x.bit[k] >> 16) | (next << 48);
    }
}

// The inverse of lfsr_step: from segments s1, s2, s3 and next, the dropped
// s0 is next ^ s2 ^ s3 ^ 2 (s1 ^ s3), with the new s1 ^ s3 in segment 0 of
// g and s2 ^ next in segment 1.
void inverse_lfsr_step(Bytes8& x) noexcept {
    std::uint64_t g[8];
    for (unsigned k = 0; k < 8; ++k)
        g[k] = x.bit[k] ^ (x.bit[k] >> 32);
    const std::uint64_t doubled[8] = {g[7], g[0] ^ g[7], g[1], g[2] ^ g[7],
                                      g[3], g[4] ^ g[7], g[5], g[6]};
    for (unsigned k = 0; k < 8; ++k) {
        const std::uint64_t dropped = (g[k] >> 16) ^ (x.bit[k] >> 32) ^ doubled[k];
        x.bit[k] = (x.bit[k] << 16) | (dropped & 0xffffu);
    }
}

// XWords: within each segment, byte j of each word gets the XOR of byte
// j of all four words.
std::uint64_t xwords(std::uint64_t x) noexcept {
    std::uint64_t sum = x ^ (x >> 8);
    sum = (sum ^ (sum >> 4)) & 0x000f'000f'000f'000fu;
    sum ^= sum << 4;
    return x ^ sum ^ (sum << 8);
}

Bytes8 quad_round(Bytes8 x, const Bytes8& first, const Bytes8& second) noexcept {
    x = sbox(xor_bytes8(x, first));
    for (auto& plane : x.bit)
        plane = gather_words(plane);
    for (unsigned step = 0; step < 4; ++step)
        lfsr_step(x);
    x = sbox(xor_bytes8(x, second));
    for (auto& plane : x.bit)
        plane = xwords(plane);
    return x;
}

// The inverse of quad_round with the same keys.
Bytes8 inverse_quad_round(Bytes8 x, const Bytes8& first, const Bytes8& second) noexcept {
    for (auto& plane : x.bit)
        plane = xwords(plane);
    x = xor_bytes8(inverse_sbox(x), second);
    for (unsigned step = 0; step < 4; ++step)
        inverse_lfsr_step(x);
    for (auto& plane : x.bit)
        plane = scatter_words(plane);
    return xor_bytes8(inverse_sbox(x), first);
}

// Swaps the block and byte indices of the lanes: lane 16 b + 4 w + j and
// lane 16 j + 4 w + b trade places. It is its own inverse.
std::uint64_t swap_block_and_byte(std::uint64_t x) noexcept {
    std::uint64_t t = ((x >> 15) ^ x) & 0x0000'aaaa'0000'aaaau;
    x ^= t ^ (t << 15);
    t = ((x >> 30) ^ x) & 0x0000'0000'cccc'ccccu;
    return x ^ t ^ (t << 30);
}

// Plane k of a block from its nibble planes, lane n for byte n.
std::uint16_t byte_plane(const Planes<std::uint32_t>& planes, unsigned k) noexcept {
    return static_cast<std::uint16_t>(planes.bit[k & 3] >> (k & 4 ? 16 : 0));
}

Bytes8 to_bytes8(const Block* blocks) noexcept {
    Bytes8 result{};
    for (unsigned b = 0; b < 4; ++b) {
        const auto planes = to_planes(load(blocks[b]));
        for (unsigned k = 0; k < 8; ++k)
            result.bit[k] |= std::uint64_t(byte_plane(planes, k)) << (16 * b);
    }
    for (auto& plane : result.bit)
        plane = swap_block_and_byte(plane);
    return result;
}

void from_bytes8(Bytes8 x, Block* blocks) noexcept {
    for (auto& plane : x.bit)
        plane = swap_block_and_byte(plane);
    for (unsigned b = 0; b < 4; ++b) {
        Planes<std::uint32_t> planes;
        for (unsigned k = 0; k < 4; ++k)
            planes.bit[k] = std::uint32_t((x.bit[k] >> (16 * b)) & 0xffffu) |
                            (std::uint32_t((x.bit[k + 4] >> (16 * b)) & 0xffffu) << 16);
        blocks[b] = store(from_planes(planes));
    }
}

// A round key for all four blocks: lane n = 4 w + j of a 16-bit plane goes
// to lanes 16 j + 4 w + b for every b.
std::uint64_t spread_key_plane(std::uint32_t plane) noexcept {
    // Transpose the 4x4 bit matrix (w, j) to (j, w).
    std::uint32_t t = ((plane >> 3) ^ plane) & 0x0a0au;
    plane ^= t ^ (t << 3);
    t = ((plane >> 6) ^ plane) & 0x00ccu;
    plane ^= t ^ (t << 6);
    // Bit c to bits 4 c to 4 c + 3.
    std::uint64_t x = plane & 0xffffu;
    x = (x | (x << 24)) & 0x0000'00ff'0000'00ffu;
    x = (x | (x << 12)) & 0x000f'000f'000f'000fu;
    x = (x | (x << 6)) & 0x0303'0303'0303'0303u;
    x = (x | (x << 3)) & 0x1111'1111'1111'1111u;
    return (x << 4) - x;
}

Bytes8 quad_key(const std::uint32_t* wide, unsigned round) noexcept {
    Bytes8 key;
    std::memcpy(key.bit, wide + 16 * round, sizeof(key.bit));
    return key;
}

} // namespace

void portable_double_round(const Block* first, Block* states) noexcept {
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

Block portable_inverse_block(const Block* schedule, Block block) noexcept {
    auto state = to_planes(load(xor_block(block, schedule[18])));
    for (unsigned i = 18; i > 0; i -= 2)
        state = inverse_round(state, key_planes(schedule[i - 2]), load(schedule[i - 1]));
    return store(from_planes(state));
}

void portable_inverse_pair(const Block* schedule, const Block* in, Block* out) noexcept {
    const auto words =
        combine(load(xor_block(in[0], schedule[18])), load(xor_block(in[1], schedule[18])));
    auto state = to_planes(words);
    for (unsigned i = 18; i > 0; i -= 2)
        state = inverse_round(state, both(key_planes(schedule[i - 2])), both(schedule[i - 1]));
    const auto result = from_planes(state);
    out[0] = store(half(result, 0));
    out[1] = store(half(result, 1));
}

void portable_quad_keys(const Block* schedule, std::uint32_t* wide) noexcept {
    for (unsigned round = 0; round < round_keys; ++round) {
        // Keys 0, 2, ..., 16 are stored in planes already.
        Planes<std::uint32_t> planes;
        if (round % 2 == 0 && round < 18)
            std::memcpy(planes.bit, schedule[round].data(), 16);
        else
            planes = to_planes(load(schedule[round]));
        std::uint64_t key[8];
        for (unsigned k = 0; k < 8; ++k)
            key[k] = spread_key_plane(byte_plane(planes, k));
        std::memcpy(wide + 16 * round, key, sizeof(key));
    }
}

void portable_quad(const std::uint32_t* wide, const Block* in, Block* out) noexcept {
    auto x = to_bytes8(in);
    for (unsigned i = 0; i < 18; i += 2)
        x = quad_round(x, quad_key(wide, i), quad_key(wide, i + 1));
    from_bytes8(xor_bytes8(x, quad_key(wide, 18)), out);
}

void portable_inverse_quad(const std::uint32_t* wide, const Block* in, Block* out) noexcept {
    auto x = xor_bytes8(to_bytes8(in), quad_key(wide, 18));
    for (unsigned i = 18; i > 0; i -= 2)
        x = inverse_quad_round(x, quad_key(wide, i - 2), quad_key(wide, i - 1));
    from_bytes8(x, out);
}

} // namespace mkv::detail
