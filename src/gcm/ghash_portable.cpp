// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-FileCopyrightText: 2016 Thomas Pornin
// SPDX-License-Identifier: MIT
#include "common/compiler.hpp"
#include "gcm/ghash.hpp"

#include <cstdint>
#include <cstring>

#if defined(__wasm_simd128__)
#include <wasm_simd128.h>
#endif

namespace mkv::detail {

// The bit-serial multiplication of NIST SP 800-38D (Algorithm 1), with
// masks instead of branches. NIST bit ordering, with the polynomial and
// accumulator in two 64-bit limbs.
void portable_ghash(Block& value, const Block* h, const Byte* data, std::size_t blocks) noexcept {
    auto hi = load_be64(value.data());
    auto lo = load_be64(value.data() + 8);
    const auto h_hi = load_be64(h[0].data());
    const auto h_lo = load_be64(h[0].data() + 8);
    while (blocks--) {
        const auto x_hi = hi ^ load_be64(data);
        const auto x_lo = lo ^ load_be64(data + 8);
        auto v_hi = h_hi;
        auto v_lo = h_lo;
        hi = lo = 0;
        for (auto bits : {x_hi, x_lo}) {
            for (unsigned i = 0; i < 64; ++i) {
                // Keep Clang from converting the masked XOR to a branch.
                const auto mask = value_barrier(std::uint64_t{0} - (bits >> 63));
                hi ^= v_hi & mask;
                lo ^= v_lo & mask;
                const auto carry = std::uint64_t{0} - (v_lo & 1);
                v_lo = (v_lo >> 1) | (v_hi << 63);
                v_hi = (v_hi >> 1) ^ (carry & 0xe100000000000000ULL);
                bits <<= 1;
            }
        }
        data += 16;
    }
    store_be64(value.data(), hi);
    store_be64(value.data() + 8, lo);
}

namespace {

// The low 64 bits of the carryless product of x and y, with integer
// multiplications ("multiplication with holes", after BearSSL's
// ghash_ctmul64): each operand is split into the four sets of every fourth
// bit, so that no column of an integer product sums more than 15 ones and
// the carries fall into the three-bit holes, never into the next bit of
// the same set.
MKV_INLINE std::uint64_t multiply_low(std::uint64_t x, std::uint64_t y) noexcept {
    constexpr std::uint64_t m0 = 0x1111'1111'1111'1111u, m1 = m0 << 1, m2 = m0 << 2, m3 = m0 << 3;
    const std::uint64_t x0 = x & m0, x1 = x & m1, x2 = x & m2, x3 = x & m3;
    const std::uint64_t y0 = y & m0, y1 = y & m1, y2 = y & m2, y3 = y & m3;
    const std::uint64_t z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    const std::uint64_t z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    const std::uint64_t z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    const std::uint64_t z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
    return (z0 & m0) | (z1 & m1) | (z2 & m2) | (z3 & m3);
}

MKV_INLINE std::uint64_t reverse_bits(std::uint64_t x) noexcept {
    x = ((x & 0x5555'5555'5555'5555u) << 1) | ((x >> 1) & 0x5555'5555'5555'5555u);
    x = ((x & 0x3333'3333'3333'3333u) << 2) | ((x >> 2) & 0x3333'3333'3333'3333u);
    x = ((x & 0x0f0f'0f0f'0f0f'0f0fu) << 4) | ((x >> 4) & 0x0f0f'0f0f'0f0f'0f0fu);
    x = ((x & 0x00ff'00ff'00ff'00ffu) << 8) | ((x >> 8) & 0x00ff'00ff'00ff'00ffu);
    x = ((x & 0x0000'ffff'0000'ffffu) << 16) | ((x >> 16) & 0x0000'ffff'0000'ffffu);
    return (x << 32) | (x >> 32);
}

#if defined(__wasm_simd128__)
// WebAssembly has no byte swap or bit reversal instruction, unlike every
// other target with SIMD128 at hand, so these use SIMD128: a shuffle swaps
// the bytes of both halves, and two nibble lookups reverse the bits of each
// byte. 11% faster per block of long runs, and 15% for single blocks, than
// the scalar code under V8 on x86-64.
MKV_INLINE v128_t swap_halves(v128_t v) noexcept {
    return wasm_i8x16_shuffle(v, v, 7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8);
}

MKV_INLINE v128_t reverse_byte_bits(v128_t v) noexcept {
    const auto low = wasm_u8x16_const(0x00, 0x80, 0x40, 0xc0, 0x20, 0xa0, 0x60, 0xe0, 0x10, 0x90,
                                      0x50, 0xd0, 0x30, 0xb0, 0x70, 0xf0);
    const auto high = wasm_u8x16_const(0x0, 0x8, 0x4, 0xc, 0x2, 0xa, 0x6, 0xe, 0x1, 0x9, 0x5, 0xd,
                                       0x3, 0xb, 0x7, 0xf);
    const auto mask = wasm_u8x16_splat(15);
    return wasm_i8x16_swizzle(low, v & mask) |
           wasm_i8x16_swizzle(high, wasm_u16x8_shr(v, 4) & mask);
}

MKV_INLINE std::uint64_t lane(v128_t v, int i) noexcept {
    return static_cast<std::uint64_t>(i ? wasm_i64x2_extract_lane(v, 1)
                                        : wasm_i64x2_extract_lane(v, 0));
}
#endif

// reverse_bits of a and b.
MKV_INLINE void reverse_pair(std::uint64_t& a, std::uint64_t& b) noexcept {
#if defined(__wasm_simd128__)
    const auto v = reverse_byte_bits(swap_halves(wasm_u64x2_make(a, b)));
    a = lane(v, 0);
    b = lane(v, 1);
#else
    a = reverse_bits(a);
    b = reverse_bits(b);
#endif
}

// H^1 to H^4 as portable_mul_powers stores them: powers[k] holds the two
// halves of H^(k + 1) as native words, and powers[4 + k] the same halves
// with their bits reversed.
constexpr unsigned stored_powers = 4;

// Blocks per reduction. On RISC-V, GCC 13 spills the products of a group of
// four to the stack, which made it 18% slower than one block at a time on a
// SiFive U74; GCC 14 and Clang 18 run groups of four 15% and 23% faster.
// On x86-64, GCC 13 runs groups of four 7% faster.
#if defined(__riscv) && defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 14
constexpr unsigned group_blocks = 1;
#else
constexpr unsigned group_blocks = stored_powers;
#endif

struct Power {
    std::uint64_t h1, h0, h1r, h0r;
};

Power load_power(const Block* powers, unsigned k) noexcept {
    Power power;
    std::memcpy(&power.h1, powers[k].data(), 16);
    std::memcpy(&power.h1r, powers[stored_powers + k].data(), 16);
    return power;
}

// These helpers are forced inline: GCC 13 kept multiply_low and add_product
// out of line.

// The Karatsuba products of a block and a power of H, before the reversal of
// the high halves and the reduction. Both are linear, so the products of
// several blocks add up before one reversal and reduction.
struct Products {
    std::uint64_t z0 = 0, z1 = 0, z2 = 0, z0h = 0, z1h = 0, z2h = 0;
};

MKV_INLINE void add_product(Products& sum, std::uint64_t y1, std::uint64_t y0, std::uint64_t y1r,
                            std::uint64_t y0r, const Power& h) noexcept {
    sum.z0 ^= multiply_low(y0, h.h0);
    sum.z1 ^= multiply_low(y1, h.h1);
    sum.z2 ^= multiply_low(y0 ^ y1, h.h0 ^ h.h1);
    sum.z0h ^= multiply_low(y0r, h.h0r);
    sum.z1h ^= multiply_low(y1r, h.h1r);
    sum.z2h ^= multiply_low(y0r ^ y1r, h.h0r ^ h.h1r);
}

MKV_INLINE void add_product(Products& sum, std::uint64_t y1, std::uint64_t y0,
                            const Power& h) noexcept {
    add_product(sum, y1, y0, reverse_bits(y1), reverse_bits(y0), h);
}

// The products of a data block, with y1:y0 added to it.
MKV_INLINE void add_block(Products& sum, const Byte* data, const Power& h, std::uint64_t y1 = 0,
                          std::uint64_t y0 = 0) noexcept {
#if defined(__wasm_simd128__)
    const auto v = wasm_v128_load(data);
    const auto halves = swap_halves(v), reversed = reverse_byte_bits(v);
    auto y1r = y1, y0r = y0;
    reverse_pair(y1r, y0r);
    add_product(sum, lane(halves, 0) ^ y1, lane(halves, 1) ^ y0, lane(reversed, 0) ^ y1r,
                lane(reversed, 1) ^ y0r, h);
#else
    add_product(sum, load_be64(data) ^ y1, load_be64(data + 8) ^ y0, h);
#endif
}

// The bit-reflected values multiply as integers: the 255-bit carryless
// product, with the high halves from the bit-reversed operands, is the
// reflected product shifted right by one. It is shifted back and reduced
// modulo x^128 + x^7 + x^2 + x + 1 into y1 and y0.
MKV_INLINE void reduce(const Products& sum, std::uint64_t& y1, std::uint64_t& y0) noexcept {
    const auto z2 = sum.z2 ^ sum.z0 ^ sum.z1;
    std::uint64_t z0h = sum.z0h, z1h = sum.z1h, z2h = sum.z2h ^ sum.z0h ^ sum.z1h, unused = 0;
    reverse_pair(z0h, z1h);
    reverse_pair(z2h, unused);
    std::uint64_t v0 = sum.z0, v1 = (z0h >> 1) ^ z2;
    std::uint64_t v2 = sum.z1 ^ (z2h >> 1), v3 = z1h >> 1;
    v3 = (v3 << 1) | (v2 >> 63);
    v2 = (v2 << 1) | (v1 >> 63);
    v1 = (v1 << 1) | (v0 >> 63);
    v0 <<= 1;
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
    y1 = v3;
    y0 = v2;
}

void store_power(Block* powers, unsigned k, std::uint64_t h1, std::uint64_t h0) noexcept {
    const std::uint64_t halves[2] = {h1, h0}, reversed[2] = {reverse_bits(h1), reverse_bits(h0)};
    std::memcpy(powers[k].data(), halves, 16);
    std::memcpy(powers[stored_powers + k].data(), reversed, 16);
}

} // namespace

void portable_mul_powers(Block* powers) noexcept {
    std::uint64_t h1 = load_be64(powers[0].data()), h0 = load_be64(powers[0].data() + 8);
    store_power(powers, 0, h1, h0);
    const auto h = load_power(powers, 0);
    for (unsigned k = 1; k < stored_powers; ++k) {
        Products product;
        add_product(product, h1, h0, h);
        reduce(product, h1, h0);
        store_power(powers, k, h1, h0);
    }
}

// Groups of group_blocks blocks, then the remaining ones, with aggregated
// reduction: block j of a group of n is multiplied by H^(n - j), with the
// running value added to the first, and the group is reduced once.
void portable_mul_ghash(Block& value, const Block* powers, const Byte* data,
                        std::size_t blocks) noexcept {
    auto y1 = load_be64(value.data());
    auto y0 = load_be64(value.data() + 8);
    Power h[stored_powers];
    for (unsigned k = 0; k < stored_powers; ++k)
        h[k] = load_power(powers, k);
    for (; blocks >= group_blocks; blocks -= group_blocks, data += 16 * group_blocks) {
        Products sum;
        add_block(sum, data, h[group_blocks - 1], y1, y0);
        for (unsigned j = 1; j < group_blocks; ++j)
            add_block(sum, data + 16 * j, h[group_blocks - 1 - j]);
        reduce(sum, y1, y0);
    }
    if (blocks) {
        Products sum;
        add_block(sum, data, h[blocks - 1], y1, y0);
        for (std::size_t j = 1; j < blocks; ++j)
            add_block(sum, data + 16 * j, h[blocks - 1 - j]);
        reduce(sum, y1, y0);
    }
    store_be64(value.data(), y1);
    store_be64(value.data() + 8, y0);
}

} // namespace mkv::detail
