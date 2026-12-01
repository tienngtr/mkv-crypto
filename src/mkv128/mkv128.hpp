// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV128_MKV128_HPP_qqdeLd
#define INCLUDED_MKV128_MKV128_HPP_qqdeLd
// The MKV-128 block cipher shared by every mode: S-box arithmetic, key
// schedule and portable block functions.
#include <mkv/types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace mkv::detail {

constexpr Byte field4(Byte a, Byte b) {
    unsigned result = 0;
    unsigned x = a;
    for (unsigned bit = 0; bit < 4; ++bit) {
        result ^= x & (0u - ((b >> bit) & 1u));
        x = (x << 1) ^ (0x13u & (0u - (x >> 3)));
    }
    return static_cast<Byte>(result);
}

constexpr Byte power4(Byte a, unsigned exponent) {
    Byte result = 1;
    for (; exponent; exponent >>= 1) {
        if (exponent & 1u)
            result = field4(result, a);
        a = field4(a, a);
    }
    return result;
}

constexpr Byte box(Byte x) {
    Byte hi = x >> 4, lo = x & 15;
    Byte low_part = field4(power4(hi, 11), lo) ^ (power4(hi, 14) & (0u - unsigned(lo == 0)));
    Byte high_part =
        field4(power4(hi, 8), power4(lo, 11)) ^ (power4(lo, 14) & (0u - unsigned(hi == 0)));
    return static_cast<Byte>((high_part << 4) ^ low_part ^ 1);
}

// The inverse of box. Without the constant and for nonzero input nibbles
// h and l, the output nibbles have log H = 8 log h + 11 log l and
// log L = 11 log h + log l (mod 15), which inverts to h = L^7 H^13 and
// l = L^14 H^7. H is 0 exactly when l is, and then L = h^14, so h = L^14;
// L is 0 exactly when h is, and then l = H^14.
constexpr Byte inverse_box(Byte y) {
    y ^= 1;
    Byte hi = y >> 4, lo = y & 15;
    Byte high_part =
        field4(power4(lo, 7), power4(hi, 13)) ^ (power4(lo, 14) & (0u - unsigned(hi == 0)));
    Byte low_part =
        field4(power4(lo, 14), power4(hi, 7)) ^ (power4(hi, 14) & (0u - unsigned(lo == 0)));
    return static_cast<Byte>((high_part << 4) | low_part);
}

// MKV-128-256 has 9 round pairs and a final whitening key.
constexpr unsigned round_keys = 19;
using Schedule = std::array<Block, round_keys>;

// Applies two rounds keyed by (first[i], zero, zero, zero) to states[i] for
// i = 0 and 1. The key schedule uses it for two independent derivations at
// a time, so implementations may pass a faster equivalent that overlaps them.
using DoubleRound = void (*)(const Block* first, Block* states) noexcept;
using BlockFunction = Block (*)(const Block* schedule, Block) noexcept;

void expand(std::span<const Byte, 32> key, Schedule& schedule, DoubleRound double_round) noexcept;

// For SIMD S-boxes that omit the constant 0x01 output offset of box. Both
// linear layers preserve a uniform byte of 0x01, so the next key of each
// S-box layer absorbs the offset, including the final whitening key.
inline void fold_box_constant(Schedule& keys) noexcept {
    for (unsigned round = 1; round < round_keys; ++round)
        for (auto& byte : keys[round])
            byte ^= 1;
}

void portable_twice(const Block*, Block*) noexcept;
// Converts a schedule from expand to the layout that portable_block and
// portable_pair take.
void portable_prepare(Schedule& keys) noexcept;
Block portable_block(const Block* schedule, Block) noexcept;
// Encrypts in[0] and in[1] together, which costs less than two blocks on
// 64-bit targets.
void portable_pair(const Block* schedule, const Block* in, Block* out) noexcept;
// Four blocks in byte planes for every round, with the round keys spread
// over the four blocks once per packet: portable_quad_keys fills
// portable_quad_key_words words from a portable_prepare schedule.
inline constexpr unsigned portable_quad_key_words = 16 * round_keys;
void portable_quad_keys(const Block* schedule, std::uint32_t* wide) noexcept;
void portable_quad(const std::uint32_t* wide, const Block* in, Block* out) noexcept;

// The inverse cipher, with the same portable_prepare schedule.
Block portable_inverse_block(const Block* schedule, Block) noexcept;
void portable_inverse_pair(const Block* schedule, const Block* in, Block* out) noexcept;
// With the wide keys of portable_quad_keys.
void portable_inverse_quad(const std::uint32_t* wide, const Block* in, Block* out) noexcept;

inline Block xor_block(Block left, const Block& right) noexcept {
    for (std::size_t i = 0; i < left.size(); ++i)
        left[i] ^= right[i];
    return left;
}

// A 96-bit IV followed by a 32-bit big-endian block counter, as in the
// inc32 counter blocks of NIST SP 800-38D. The CTR kernels use this layout.
using Iv96 = std::array<Byte, 12>;

inline Block counter_block(const Iv96& nonce, std::uint32_t count) noexcept {
    Block block{};
    for (std::size_t i = 0; i < nonce.size(); ++i)
        block[i] = nonce[i];
    for (unsigned i = 0; i < 4; ++i)
        block[12 + i] = static_cast<Byte>(count >> (24 - 8 * i));
    return block;
}

} // namespace mkv::detail

#endif // INCLUDED_MKV128_MKV128_HPP_qqdeLd
