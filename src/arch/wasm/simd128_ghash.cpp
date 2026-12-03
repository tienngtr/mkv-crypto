// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// GHASH on SIMD128, which has no carryless multiplication. As in
// portable-mul (multiplication with holes), operands split into every
// fourth bit multiply as integers
// whose columns never carry into the next bit of the same set, but here
// i32x4.dot_i16x8_s (PMADDWD on x86-64) forms eight 16-bit products per
// instruction. A group of eight blocks has one 16-bit lane per block, each
// multiplied by its power of H from H^8 to H^1, and the dot product adds the
// products of two blocks, which the group sums anyway before its one
// reduction (aggregated reduction). Three Karatsuba levels turn a 128-bit product into 27 products
// of 16-bit pieces, each 16 dot products of the four sets of bits.
#include "arch/wasm/kernels.hpp"
#include "common/compiler.hpp"
#include "gcm/ghash.hpp"

#include <wasm_simd128.h>

#include <cstdint>
#include <cstring>

namespace mkv::detail {
namespace {

using Vector = v128_t;

constexpr unsigned group_blocks = 8;

// Runs this long or longer go through a group padded with zero blocks, and
// shorter ones through portable-mul with H^1..H^4.
constexpr std::size_t padded_group_min = 5;

// A three-level Karatsuba product of 128-bit values in 16-bit pieces has 27
// leaf products.
constexpr unsigned leaf_count = 27;

struct Constants {
    // Bit k of each 4-bit column, in 16- and 32-bit lanes alike.
    alignas(16) std::uint32_t column_bit[4][4];
    alignas(16) std::uint32_t low16[4];
    // Each nibble with its bits reversed, in the high and the low nibble.
    alignas(16) std::uint8_t reversed_high[16];
    alignas(16) std::uint8_t reversed_low[16];
    alignas(16) std::uint8_t fifteen[16];
};

alignas(16) constexpr Constants constants{
    {{0x11111111, 0x11111111, 0x11111111, 0x11111111},
     {0x22222222, 0x22222222, 0x22222222, 0x22222222},
     {0x44444444, 0x44444444, 0x44444444, 0x44444444},
     {0x88888888, 0x88888888, 0x88888888, 0x88888888}},
    {0xffff, 0xffff, 0xffff, 0xffff},
    {0x00, 0x80, 0x40, 0xc0, 0x20, 0xa0, 0x60, 0xe0, 0x10, 0x90, 0x50, 0xd0, 0x30, 0xb0, 0x70,
     0xf0},
    {0x0, 0x8, 0x4, 0xc, 0x2, 0xa, 0x6, 0xe, 0x1, 0x9, 0x5, 0xd, 0x3, 0xb, 0x7, 0xf},
    {15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15},
};

// Hides x from the optimizer, so that the constants are loaded once instead
// of being rebuilt from immediates at every use (see simd128.cpp).
template <class T> MKV_INLINE T opaque(T x) {
    asm("" : "+r"(x));
    return x;
}

// A block's bytes, which GHASH reads as a big-endian 128-bit value, as a
// little-endian one.
MKV_INLINE Vector reverse_bytes(Vector v) {
    return wasm_i8x16_shuffle(v, v, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
}

MKV_INLINE Vector swap_halves(Vector v) { return wasm_i64x2_shuffle(v, v, 1, 0); }

// A lookup with indices below 16.
MKV_INLINE Vector lookup(Vector table, Vector index) {
#if defined(__wasm_relaxed_simd__)
    return wasm_i8x16_relaxed_swizzle(table, index);
#else
    return wasm_i8x16_swizzle(table, index);
#endif
}

// The bits of each 64-bit lane reversed, from a byte reversal and two
// nibble lookups.
MKV_INLINE Vector reverse_bits64(Vector v, const Constants* k) {
    const auto mask = wasm_v128_load(k->fifteen);
    v = wasm_i8x16_shuffle(v, v, 7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8);
    return lookup(wasm_v128_load(k->reversed_high), v & mask) |
           lookup(wasm_v128_load(k->reversed_low), wasm_u16x8_shr(v, 4) & mask);
}

// The 8x8 transpose of 16-bit lanes: lane b of out[k] is lane k of in[b].
MKV_INLINE void transpose(const Vector in[8], Vector out[8]) {
    Vector pairs[8], quads[8];
    for (unsigned i = 0; i < 4; ++i) {
        pairs[2 * i] = wasm_i16x8_shuffle(in[2 * i], in[2 * i + 1], 0, 8, 1, 9, 2, 10, 3, 11);
        pairs[2 * i + 1] = wasm_i16x8_shuffle(in[2 * i], in[2 * i + 1], 4, 12, 5, 13, 6, 14, 7, 15);
    }
    for (unsigned i = 0; i < 2; ++i) {
        const auto* p = pairs + 4 * i;
        quads[4 * i] = wasm_i32x4_shuffle(p[0], p[2], 0, 4, 1, 5);
        quads[4 * i + 1] = wasm_i32x4_shuffle(p[0], p[2], 2, 6, 3, 7);
        quads[4 * i + 2] = wasm_i32x4_shuffle(p[1], p[3], 0, 4, 1, 5);
        quads[4 * i + 3] = wasm_i32x4_shuffle(p[1], p[3], 2, 6, 3, 7);
    }
    for (unsigned k = 0; k < 4; ++k) {
        out[2 * k] = wasm_i64x2_shuffle(quads[k], quads[4 + k], 0, 2);
        out[2 * k + 1] = wasm_i64x2_shuffle(quads[k], quads[4 + k], 1, 3);
    }
}

// The masks of bit k of each 4-bit column.
struct Masks {
    Vector bit[4];
};

MKV_INLINE Masks load_masks(const Constants* k) {
    return {
        {wasm_v128_load(k->column_bit[0]), wasm_v128_load(k->column_bit[1]),
         wasm_v128_load(k->column_bit[2]), wasm_v128_load(k->column_bit[3])}
    };
}

// Each 16-bit piece splits into the four sets of every fourth bit, so that
// an integer product of two sets has at most four ones in each 4-bit column
// and the sum of two products never carries out of a column. The signed dot
// product needs operands below bit 15, so the sets of bits 0 to 2 stay in
// place and the set of bit 3 moves down to bit 2 (one place below its
// value). H also keeps shifted copies of its sets, chosen so that 12 of the
// 16 products of a leaf land at their value's position, as below.
MKV_INLINE void split_data(Vector pieces, Vector sets[4], const Masks& m) {
    sets[0] = pieces & m.bit[0];
    sets[1] = pieces & m.bit[1];
    sets[2] = pieces & m.bit[2];
    sets[3] = wasm_u16x8_shr(pieces, 1) & m.bit[2];
}

// The sets of bits 0 to 2 in place, then bit 3 moved down to bit 2, bit 0
// moved up to bit 1 and bit 1 moved up to bit 2.
constexpr unsigned key_sets = 6;

MKV_INLINE void split_key(Vector pieces, Vector sets[key_sets], const Masks& m) {
    const auto up = wasm_i16x8_shl(pieces, 1);
    sets[0] = pieces & m.bit[0];
    sets[1] = pieces & m.bit[1];
    sets[2] = pieces & m.bit[2];
    sets[3] = wasm_u16x8_shr(pieces, 1) & m.bit[2];
    sets[4] = up & m.bit[1];
    sets[5] = up & m.bit[2];
}

// The Karatsuba operands of eight pieces: leaf 9 a + 3 b + c takes, at each
// of the three levels, the low half (0), the high half (1) or their sum (2).
MKV_INLINE void karatsuba_leaves(const Vector pieces[8], Vector out[leaf_count]) {
    Vector halves[3][4];
    for (unsigned k = 0; k < 4; ++k) {
        halves[0][k] = pieces[k];
        halves[1][k] = pieces[4 + k];
        halves[2][k] = pieces[k] ^ pieces[4 + k];
    }
    for (unsigned a = 0; a < 3; ++a) {
        const auto* h = halves[a];
        const Vector quarters[3][2] = {{h[0], h[1]}, {h[2], h[3]}, {h[0] ^ h[2], h[1] ^ h[3]}};
        for (unsigned b = 0; b < 3; ++b) {
            out[9 * a + 3 * b] = quarters[b][0];
            out[9 * a + 3 * b + 1] = quarters[b][1];
            out[9 * a + 3 * b + 2] = quarters[b][0] ^ quarters[b][1];
        }
    }
}

// The four sets of each leaf of H^8..H^1, one power per lane, prepared once
// per call.
struct Leaves {
    Vector sets[leaf_count][key_sets];
};

// powers[k] holds H^(k + 1) as portable-mul stores it: its high and low
// 64-bit halves as native words.
void prepare(const Block* powers, Leaves& out) noexcept {
    const auto masks = load_masks(opaque(&constants));
    Vector rows[group_blocks], pieces[8], leaves[leaf_count];
    for (unsigned b = 0; b < group_blocks; ++b)
        rows[b] = swap_halves(wasm_v128_load(powers[group_blocks - 1 - b].data()));
    transpose(rows, pieces);
    karatsuba_leaves(pieces, leaves);
    for (unsigned q = 0; q < leaf_count; ++q)
        split_key(leaves[q], out.sets[q], masks);
}

// The carryless product of the 16-bit leaves of x and h in each 32-bit lane,
// summed over the two blocks of the lane. The product of x's set i and h's
// set j belongs at bit i + j of each column. Products are added in four
// sums by that position modulo 4; the few that the operand shifts leave one
// or two places low, or a column low, are shifted up first. Each sum then
// keeps the low bit of its columns, the parity of the column's ones.
MKV_INLINE Vector leaf_product(Vector leaf, const Vector h[key_sets], const Masks& m) {
    Vector x[4];
    split_data(leaf, x, m);
    const auto dot = [](Vector a, Vector b) { return wasm_i32x4_dot_i16x8(a, b); };
    const auto at0 =
        dot(x[0], h[0]) ^ dot(x[2], h[2]) ^ dot(x[3], h[5]) ^ wasm_i32x4_shl(dot(x[1], h[3]), 1);
    const auto at1 =
        dot(x[0], h[1]) ^ dot(x[1], h[0]) ^ wasm_i32x4_shl(dot(x[2], h[3]) ^ dot(x[3], h[2]), 1);
    const auto at2 =
        dot(x[0], h[2]) ^ dot(x[1], h[1]) ^ dot(x[2], h[0]) ^ wasm_i32x4_shl(dot(x[3], h[3]), 2);
    const auto at3 =
        dot(x[1], h[2]) ^ dot(x[2], h[1]) ^ dot(x[3], h[4]) ^ wasm_i32x4_shl(dot(x[0], h[3]), 1);
    return (at0 & m.bit[0]) ^ (at1 & m.bit[1]) ^ (at2 & m.bit[2]) ^ (at3 & m.bit[3]);
}

// Lane i of the result is the XOR of the lanes of the i-th argument.
MKV_INLINE Vector fold_lanes(Vector a, Vector b, Vector c, Vector d) {
    const auto ab = wasm_i32x4_shuffle(a, b, 0, 4, 1, 5) ^ wasm_i32x4_shuffle(a, b, 2, 6, 3, 7);
    const auto cd = wasm_i32x4_shuffle(c, d, 0, 4, 1, 5) ^ wasm_i32x4_shuffle(c, d, 2, 6, 3, 7);
    return wasm_i64x2_shuffle(ab, cd, 0, 2) ^ wasm_i64x2_shuffle(ab, cd, 1, 3);
}

MKV_INLINE std::uint64_t lane(Vector v, int i) {
    return static_cast<std::uint64_t>(i ? wasm_i64x2_extract_lane(v, 1)
                                        : wasm_i64x2_extract_lane(v, 0));
}

// portable-mul's reduction of the 255-bit carryless product v3:v2:v1:v0 of
// the bit-reflected values: shifted up by one and reduced modulo
// x^128 + x^7 + x^2 + x + 1 into the halves y1 and y0.
MKV_INLINE void reduce(std::uint64_t v0, std::uint64_t v1, std::uint64_t v2, std::uint64_t v3,
                       std::uint64_t& y1, std::uint64_t& y0) {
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

// Eight blocks, with y, the running value as a little-endian 128-bit value,
// added to the first. Returns the new running value. Not inlined, since it is
// called for whole and padded groups.
Vector hash_group(Vector y, const Byte* data, const Leaves& h) noexcept {
    const auto* k = opaque(&constants);
    const auto masks = load_masks(k);
    Vector rows[group_blocks], pieces[8], leaves[leaf_count];
    for (unsigned b = 0; b < group_blocks; ++b)
        rows[b] = reverse_bytes(wasm_v128_load(data + 16 * b));
    rows[0] ^= y;
    transpose(rows, pieces);
    // The sets of each leaf are split where they are used, which costs fewer
    // instructions than storing four times as many leaves.
    karatsuba_leaves(pieces, leaves);
    Vector products[leaf_count];
    for (unsigned q = 0; q < leaf_count; ++q)
        products[q] = leaf_product(leaves[q], h.sets[q], masks);
    // Karatsuba recombination, with each product as 32-bit values at 16-bit
    // offsets: three of 32-bit operands, then seven of 64-bit operands, then
    // fifteen of the whole.
    Vector quarters[9][3];
    for (unsigned q = 0; q < 9; ++q) {
        const auto* p = products + 3 * q;
        quarters[q][0] = p[0];
        quarters[q][1] = p[2] ^ p[0] ^ p[1];
        quarters[q][2] = p[1];
    }
    Vector halves[3][7];
    for (unsigned a = 0; a < 3; ++a) {
        const auto *low = quarters[3 * a], *high = quarters[3 * a + 1], *sum = quarters[3 * a + 2];
        Vector middle[3];
        for (unsigned o = 0; o < 3; ++o)
            middle[o] = sum[o] ^ low[o] ^ high[o];
        halves[a][0] = low[0];
        halves[a][1] = low[1];
        halves[a][2] = low[2] ^ middle[0];
        halves[a][3] = middle[1];
        halves[a][4] = middle[2] ^ high[0];
        halves[a][5] = high[1];
        halves[a][6] = high[2];
    }
    Vector whole[16];
    for (unsigned o = 0; o < 16; ++o)
        whole[o] = wasm_i64x2_const(0, 0);
    for (unsigned o = 0; o < 7; ++o) {
        whole[o] ^= halves[0][o];
        whole[o + 4] ^= halves[2][o] ^ halves[0][o] ^ halves[1][o];
        whole[o + 8] ^= halves[1][o];
    }
    // Sum the lanes: lane i of sums[g] is the value at offset 4 g + i. Its
    // high 16 bits move to the next offset, and each offset narrows to its
    // 16-bit piece of the 255-bit product.
    const auto low16 = wasm_v128_load(k->low16);
    Vector pieces32[4], carry = wasm_i64x2_const(0, 0);
    for (unsigned g = 0; g < 4; ++g) {
        const auto sums =
            fold_lanes(whole[4 * g], whole[4 * g + 1], whole[4 * g + 2], whole[4 * g + 3]);
        const auto high = wasm_u32x4_shr(sums, 16);
        pieces32[g] = (sums & low16) ^ wasm_i32x4_shuffle(carry, high, 3, 4, 5, 6);
        carry = high;
    }
    const auto low = wasm_u16x8_narrow_i32x4(pieces32[0], pieces32[1]);
    const auto high = wasm_u16x8_narrow_i32x4(pieces32[2], pieces32[3]);
    std::uint64_t y1, y0;
    reduce(lane(low, 0), lane(low, 1), lane(high, 0), lane(high, 1), y1, y0);
    return wasm_u64x2_make(y0, y1);
}

// portable-mul with H^1..H^4 from powers, for runs too short for a group.
void hash_short(Block& state, const Block* powers, const Byte* data, std::size_t blocks) noexcept {
    // A run of n < 4 blocks reads only H^1..H^n.
    Block portable[8]{};
    const auto used = blocks < 4 ? blocks : 4;
    const auto* k = opaque(&constants);
    for (unsigned i = 0; i < used; ++i) {
        const auto power = wasm_v128_load(powers[i].data());
        wasm_v128_store(portable[i].data(), power);
        wasm_v128_store(portable[4 + i].data(), reverse_bits64(power, k));
    }
    portable_mul_ghash(state, portable, data, blocks);
    secure_zero(portable, sizeof portable);
}

// The bits of the low half of x spread to the even positions: the carryless
// square of a 32-bit value.
std::uint64_t spread(std::uint64_t x) noexcept {
    x &= 0xffff'ffffu;
    x = (x | (x << 16)) & 0x0000'ffff'0000'ffffu;
    x = (x | (x << 8)) & 0x00ff'00ff'00ff'00ffu;
    x = (x | (x << 4)) & 0x0f0f'0f0f'0f0f'0f0fu;
    x = (x | (x << 2)) & 0x3333'3333'3333'3333u;
    return (x | (x << 1)) & 0x5555'5555'5555'5555u;
}

// The square of a power of H in portable-mul's halves, which squaring
// spreads to the even bits before the reduction.
Block square(const Block& power) noexcept {
    std::uint64_t h[2];
    std::memcpy(h, power.data(), 16);
    reduce(spread(h[1]), spread(h[1] >> 32), spread(h[0]), spread(h[0] >> 32), h[0], h[1]);
    Block out;
    std::memcpy(out.data(), h, 16);
    return out;
}

// A power of H in portable-mul's halves times H, by portable-mul over one
// zero block.
Block times_h(const Block& power, const Block* powers) noexcept {
    std::uint64_t h[2];
    std::memcpy(h, power.data(), 16);
    Block value;
    store_be64(value.data(), h[0]);
    store_be64(value.data() + 8, h[1]);
    const Block zero{};
    portable_mul_ghash(value, powers, zero.data(), 1);
    h[0] = load_be64(value.data());
    h[1] = load_be64(value.data() + 8);
    Block out;
    std::memcpy(out.data(), h, 16);
    return out;
}

} // namespace

// H^1..H^8 as portable-mul stores H^1..H^4, so that runs too short for a
// group can use portable-mul. Squares, which cost a few shifts, give H^6 and
// H^8, and portable-mul H^5 and H^7.
void simd128_ghash_powers(Block* powers) noexcept {
    portable_mul_powers(powers);
    Block higher[4];
    higher[1] = square(powers[2]);
    higher[3] = square(powers[3]);
    higher[0] = times_h(powers[3], powers);
    higher[2] = times_h(higher[1], powers);
    std::memcpy(powers + 4, higher, sizeof higher);
}

void simd128_ghash(Block& state, const Block* powers, const Byte* data,
                   std::size_t blocks) noexcept {
    if (blocks < padded_group_min) {
        hash_short(state, powers, data, blocks);
        return;
    }
    Leaves h;
    prepare(powers, h);
    auto y = reverse_bytes(wasm_v128_load(state.data()));
    for (; blocks >= group_blocks; blocks -= group_blocks, data += 16 * group_blocks)
        y = hash_group(y, data, h);
    if (blocks >= padded_group_min) {
        // The last blocks in the last lanes, behind zero blocks, so that each
        // meets the power of H it needs, with the running value added to the
        // first.
        alignas(16) Byte padded[16 * group_blocks] = {};
        auto* first = padded + 16 * (group_blocks - blocks);
        std::memcpy(first, data, 16 * blocks);
        wasm_v128_store(first, wasm_v128_load(first) ^ reverse_bytes(y));
        y = hash_group(wasm_i64x2_const(0, 0), padded, h);
        secure_zero(padded, sizeof padded);
        blocks = 0;
    }
    wasm_v128_store(state.data(), reverse_bytes(y));
    secure_zero(&h, sizeof h);
    if (blocks)
        hash_short(state, powers, data, blocks);
}

} // namespace mkv::detail
