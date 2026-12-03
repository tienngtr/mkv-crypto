// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// GHASH with the 64-bit PMULL instructions. Values are kept with the bits of
// each byte reversed (one RBIT), so that bit i of the little-endian 128-bit
// value is the coefficient of x^i. As in the x86 kernels, eight powers of H
// are stored highest first, Karatsuba middle terms are corrected once per
// reduction and each group of up to eight blocks has one reduction.
#include "arch/arm64/kernels.hpp"

#include <arm_neon.h>

namespace mkv::detail {
namespace {

using V = uint8x16_t;

// powers[i] holds H^(stored_powers - i).
constexpr unsigned stored_powers = 8;

V load(const Byte* p) { return vrbitq_u8(vld1q_u8(p)); }

void store(Byte* p, V x) { vst1q_u8(p, vrbitq_u8(x)); }

V multiply_low(V a, V b) {
    return vreinterpretq_u8_p128(vmull_p64(vgetq_lane_p64(vreinterpretq_p64_u8(a), 0),
                                           vgetq_lane_p64(vreinterpretq_p64_u8(b), 0)));
}

V multiply_high(V a, V b) {
    return vreinterpretq_u8_p128(vmull_high_p64(vreinterpretq_p64_u8(a), vreinterpretq_p64_u8(b)));
}

V multiply_by(V a, unsigned lane, poly64_t b) {
    const auto x = vreinterpretq_p64_u8(a);
    return vreinterpretq_u8_p128(vmull_p64(lane ? vgetq_lane_p64(x, 1) : vgetq_lane_p64(x, 0), b));
}

// An unreduced sum of products: lo, the Karatsuba term (a_lo ^ a_hi) *
// (b_lo ^ b_hi) and hi. reduce subtracts lo and hi from the middle term.
struct Product {
    V lo, middle, hi;

    void add(Product other) {
        lo ^= other.lo;
        middle ^= other.middle;
        hi ^= other.hi;
    }
};

Product multiply(V a, V b) {
    return {
        multiply_low(a, b), multiply_low(a ^ vextq_u8(a, a, 8), b ^ vextq_u8(b, b, 8)),
        multiply_high(a, b)
    };
}

// Reduces modulo x^128 + x^7 + x^2 + x + 1 with two multiplies: the top 64
// bits fold into bits 64..134, and bits 128..191 with that overflow fold
// into the low half.
V reduce(Product p) {
    const auto zero = vdupq_n_u8(0);
    const auto middle = p.middle ^ p.lo ^ p.hi;
    const auto lower = p.lo ^ vextq_u8(zero, middle, 8);
    const auto upper = p.hi ^ vextq_u8(middle, zero, 8);
    constexpr poly64_t polynomial = 0x87;
    const auto top = multiply_by(upper, 1, polynomial);
    const auto rest = multiply_by(upper ^ vextq_u8(top, zero, 8), 0, polynomial);
    return lower ^ vextq_u8(zero, top, 8) ^ rest;
}

// Absorbs count blocks, from 1 to stored_powers, with one reduction: block i
// is multiplied by H^(count - i).
V absorb(V value, const Block* powers, const Byte* data, unsigned count) noexcept {
    const auto* h = powers + stored_powers - count;
    auto sum = multiply(value ^ load(data), vld1q_u8(h[0].data()));
    for (unsigned i = 1; i < count; ++i)
        sum.add(multiply(load(data + 16 * i), vld1q_u8(h[i].data())));
    return reduce(sum);
}

} // namespace

void pmull_powers(Block* powers) noexcept {
    const auto h = load(powers[0].data());
    auto power = h;
    for (unsigned k = 1; k <= stored_powers; ++k) {
        vst1q_u8(powers[stored_powers - k].data(), power);
        if (k != stored_powers)
            power = reduce(multiply(power, h));
    }
}

void pmull_hash(Block& state, const Block* powers, const Byte* data, std::size_t count) noexcept {
    auto value = load(state.data());
    for (; count >= stored_powers; count -= stored_powers, data += 16 * stored_powers)
        value = absorb(value, powers, data, stored_powers);
    if (count)
        value = absorb(value, powers, data, static_cast<unsigned>(count));
    store(state.data(), value);
}

} // namespace mkv::detail
