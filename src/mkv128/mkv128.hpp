// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV128_MKV128_HPP_qqdeLd
#define INCLUDED_MKV128_MKV128_HPP_qqdeLd
// The MKV-128 block cipher of TCVN 14263:2024 with 256-bit keys, shared by
// every mode: S-box arithmetic, key schedule and portable block functions.
// Section numbers (§) refer to docs/draft-nbcuong-mkv-block-cipher-00.txt,
// whose names the code follows.
//
// The 16-byte state is four 32-bit words, the spec's sub-states X_0..X_3:
// word w is bytes 4w..4w+3. Each of the nine rounds (§2.2.5) is
//
//   AddRoundKey RK_2r, SubCells, MixWords, AddRoundKey RK_2r+1, SubCells, XWords
//
// and the final transformation adds RK_18, the spec's K_post. RK_2r and
// RK_2r+1 are the halves K_r^0 and K_r^1 of the spec's round key K_r; a
// Schedule holds RK_0..RK_18, so "round key i" in the code means RK_i.
// - SubCells (§2.4.1) applies sbox to every byte.
// - MixWords (§2.4.3) rotates word w so that it starts with its byte w, then
//   multiplies it by the matrix M_4 over GF(2^8) modulo
//   x^8 + x^5 + x^3 + x + 1. M_4 = A^4 for the companion matrix A of the
//   LFSR (s0, s1, s2, s3) -> (s1, s2, s3, s0 + 2 s1 + s2 + 3 s3), which
//   makes it a recursive MDS matrix, as in PHOTON and LED, so every
//   implementation computes it as four LFSR steps per word, with xtime for
//   the multiplication by 2. (The draft's matrix shows 0x0C in rows 2 and 3
//   where its component equations, and these LFSR steps, give 0x0D.)
// - XWords (§2.4.5) replaces each word by the XOR of the other three. It is
//   its own inverse.
// SubCells and MixWords work on each word separately; only XWords mixes
// the words.
#include <mkv/types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace mkv::detail {

// Multiplication in GF(16) modulo x^4 + x + 1 (0x13), the field of the
// S-box's nibbles.
constexpr Byte gf16_mul(Byte a, Byte b) {
    unsigned result = 0;
    unsigned x = a;
    for (unsigned bit = 0; bit < 4; ++bit) {
        result ^= x & (0u - ((b >> bit) & 1u));
        x = (x << 1) ^ (0x13u & (0u - (x >> 3)));
    }
    return static_cast<Byte>(result);
}

constexpr Byte gf16_pow(Byte a, unsigned exponent) {
    Byte result = 1;
    for (; exponent; exponent >>= 1) {
        if (exponent & 1u)
            result = gf16_mul(result, a);
        a = gf16_mul(a, a);
    }
    return result;
}

// The S-box S of SubCells (§2.4.1), which the spec gives as a table, in the
// algebraic form that the implementations compute: with h and l the high
// and low nibbles in GF(16), the high output nibble is h^8 l^11, or l^14 if
// h is 0, and the low one h^11 l, or h^14 if l is 0, plus the constant
// 0x01. x^14 is the inverse of x, and 0 for 0. tests/mkv128_test.cpp checks
// it against the table.
constexpr Byte sbox(Byte x) {
    Byte hi = x >> 4, lo = x & 15;
    Byte low_part = gf16_mul(gf16_pow(hi, 11), lo) ^ (gf16_pow(hi, 14) & (0u - unsigned(lo == 0)));
    Byte high_part =
        gf16_mul(gf16_pow(hi, 8), gf16_pow(lo, 11)) ^ (gf16_pow(lo, 14) & (0u - unsigned(hi == 0)));
    return static_cast<Byte>((high_part << 4) ^ low_part ^ 1);
}

// The inverse of sbox. Without the constant and for nonzero input nibbles
// h and l, the output nibbles have log H = 8 log h + 11 log l and
// log L = 11 log h + log l (mod 15), which inverts to h = L^7 H^13 and
// l = L^14 H^7. H is 0 exactly when l is, and then L = h^14, so h = L^14;
// L is 0 exactly when h is, and then l = H^14.
constexpr Byte inverse_sbox(Byte y) {
    y ^= 1;
    Byte hi = y >> 4, lo = y & 15;
    Byte high_part =
        gf16_mul(gf16_pow(lo, 7), gf16_pow(hi, 13)) ^ (gf16_pow(lo, 14) & (0u - unsigned(hi == 0)));
    Byte low_part =
        gf16_mul(gf16_pow(lo, 14), gf16_pow(hi, 7)) ^ (gf16_pow(hi, 14) & (0u - unsigned(lo == 0)));
    return static_cast<Byte>((high_part << 4) | low_part);
}

// MKV-128 with a 256-bit key has 9 rounds of two keys each and the final
// key K_post: RK_0..RK_18.
constexpr unsigned round_keys = 19;
using Schedule = std::array<Block, round_keys>;

// Applies two rounds keyed by (first[i], zero, zero, zero) to states[i] for
// i = 0 and 1, which is one derivation step of the key schedule (§2.5, steps
// 3.1 and 3.2, or 3.3 and 3.4). The key schedule runs two independent
// derivations at a time, so implementations may pass a faster equivalent
// that overlaps them.
using DoubleRound = void (*)(const Block* first, Block* states) noexcept;
using BlockFunction = Block (*)(const Block* schedule, Block) noexcept;

void expand(std::span<const Byte, 32> key, Schedule& schedule, DoubleRound double_round) noexcept;

// For SIMD S-boxes that omit the constant 0x01 output offset of sbox. Both
// linear layers preserve a uniform byte of 0x01, so the next key of each
// S-box layer absorbs the offset, including the final whitening key.
inline void fold_sbox_constant(Schedule& keys) noexcept {
    for (unsigned round = 1; round < round_keys; ++round)
        for (auto& byte : keys[round])
            byte ^= 1;
}

void portable_double_round(const Block*, Block*) noexcept;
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
