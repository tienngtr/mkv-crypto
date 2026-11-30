// SPDX-License-Identifier: MIT
// GHASH with the 64-bit PMULL instructions. Values are kept with the bits of
// each byte reversed, so that bit i of the little-endian 128-bit value is
// the coefficient of x^i, the same layout as the x86 PCLMULQDQ kernel.
#include "arch/arm64/kernels.hpp"

#include <arm_neon.h>

namespace mkv::detail {
namespace {
using V = uint8x16_t;

V load(const Byte* p) { return vrbitq_u8(vld1q_u8(p)); }
void store(Byte* p, V x) { vst1q_u8(p, vrbitq_u8(x)); }

V multiply_low(V a, V b) {
    return vreinterpretq_u8_p128(vmull_p64(vgetq_lane_p64(vreinterpretq_p64_u8(a), 0),
                                           vgetq_lane_p64(vreinterpretq_p64_u8(b), 0)));
}
V multiply_high(V a, V b) {
    return vreinterpretq_u8_p128(vmull_high_p64(vreinterpretq_p64_u8(a), vreinterpretq_p64_u8(b)));
}
V multiply_high_by(V a, poly64_t b) {
    return vreinterpretq_u8_p128(vmull_p64(vgetq_lane_p64(vreinterpretq_p64_u8(a), 1), b));
}
V multiply_low_by(V a, poly64_t b) {
    return vreinterpretq_u8_p128(vmull_p64(vgetq_lane_p64(vreinterpretq_p64_u8(a), 0), b));
}

// An unreduced Karatsuba product.
struct Product {
    V lo, middle, hi;
    void add(Product other) {
        lo ^= other.lo;
        middle ^= other.middle;
        hi ^= other.hi;
    }
};

Product multiply(V a, V b) {
    return {multiply_low(a, b), multiply_low(a ^ vextq_u8(a, a, 8), b ^ vextq_u8(b, b, 8)),
            multiply_high(a, b)};
}

// Reduces modulo x^128 + x^7 + x^2 + x + 1.
V finish(Product p) {
    const auto zero = vdupq_n_u8(0);
    const auto middle = p.middle ^ p.lo ^ p.hi;
    const auto lower = p.lo ^ vextq_u8(zero, middle, 8);
    const auto upper = p.hi ^ vextq_u8(middle, zero, 8);
    constexpr poly64_t polynomial = 0x87;
    const auto high = multiply_high_by(upper, polynomial);
    const auto overflow = multiply_high_by(high, polynomial);
    return lower ^ multiply_low_by(upper, polynomial) ^ vextq_u8(zero, high, 8) ^ overflow;
}
} // namespace

void pmull_powers(Block* powers) noexcept {
    const auto base = load(powers[0].data());
    auto power = base;
    for (unsigned i = 0; i < 4; ++i) {
        vst1q_u8(powers[i].data(), power);
        if (i != 3)
            power = finish(multiply(power, base));
    }
}

void pmull_hash(Block& state, const Block* powers, const Byte* data, std::size_t count) noexcept {
    auto value = load(state.data());
    const auto h1 = vld1q_u8(powers[0].data());
    const auto h2 = vld1q_u8(powers[1].data());
    const auto h3 = vld1q_u8(powers[2].data());
    const auto h4 = vld1q_u8(powers[3].data());
    if (count >= 16) {
        // Eight blocks per reduction halve the serial multiply-reduce chain.
        // H^5..H^8 are derived here so the key context keeps its layout.
        const auto h5 = finish(multiply(h4, h1));
        const auto h6 = finish(multiply(h4, h2));
        const auto h7 = finish(multiply(h4, h3));
        const auto h8 = finish(multiply(h4, h4));
        while (count >= 8) {
            auto sum = multiply(value ^ load(data), h8);
            sum.add(multiply(load(data + 16), h7));
            sum.add(multiply(load(data + 32), h6));
            sum.add(multiply(load(data + 48), h5));
            sum.add(multiply(load(data + 64), h4));
            sum.add(multiply(load(data + 80), h3));
            sum.add(multiply(load(data + 96), h2));
            sum.add(multiply(load(data + 112), h1));
            value = finish(sum);
            data += 128;
            count -= 8;
        }
    }
    while (count >= 4) {
        auto sum = multiply(value ^ load(data), h4);
        sum.add(multiply(load(data + 16), h3));
        sum.add(multiply(load(data + 32), h2));
        sum.add(multiply(load(data + 48), h1));
        value = finish(sum);
        data += 64;
        count -= 4;
    }
    while (count--) {
        value = finish(multiply(value ^ load(data), h1));
        data += 16;
    }
    store(state.data(), value);
}
} // namespace mkv::detail
