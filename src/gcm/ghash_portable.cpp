// SPDX-License-Identifier: MIT
#include "common/compiler.hpp"
#include "gcm/ghash.hpp"

namespace mkv::detail {

// NIST bit ordering, with the polynomial and accumulator in two 64-bit limbs.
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
// multiplications: each operand is split into the four sets of every fourth
// bit, so that no column of an integer product sums more than 15 ones and
// never carries into the next bit of the same set. After BearSSL's
// ghash_ctmul64.
std::uint64_t multiply_low(std::uint64_t x, std::uint64_t y) noexcept {
    constexpr std::uint64_t m0 = 0x1111'1111'1111'1111u, m1 = m0 << 1, m2 = m0 << 2, m3 = m0 << 3;
    const std::uint64_t x0 = x & m0, x1 = x & m1, x2 = x & m2, x3 = x & m3;
    const std::uint64_t y0 = y & m0, y1 = y & m1, y2 = y & m2, y3 = y & m3;
    const std::uint64_t z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    const std::uint64_t z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    const std::uint64_t z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    const std::uint64_t z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
    return (z0 & m0) | (z1 & m1) | (z2 & m2) | (z3 & m3);
}

std::uint64_t reverse_bits(std::uint64_t x) noexcept {
    x = ((x & 0x5555'5555'5555'5555u) << 1) | ((x >> 1) & 0x5555'5555'5555'5555u);
    x = ((x & 0x3333'3333'3333'3333u) << 2) | ((x >> 2) & 0x3333'3333'3333'3333u);
    x = ((x & 0x0f0f'0f0f'0f0f'0f0fu) << 4) | ((x >> 4) & 0x0f0f'0f0f'0f0f'0f0fu);
    x = ((x & 0x00ff'00ff'00ff'00ffu) << 8) | ((x >> 8) & 0x00ff'00ff'00ff'00ffu);
    x = ((x & 0x0000'ffff'0000'ffffu) << 16) | ((x >> 16) & 0x0000'ffff'0000'ffffu);
    return (x << 32) | (x >> 32);
}

} // namespace

// The bit-reflected values multiply as integers: the 255-bit carryless
// product of the two halves' Karatsuba products, with the high halves from
// the bit-reversed operands, is the reflected product shifted right by one.
// It is shifted back and reduced modulo x^128 + x^7 + x^2 + x + 1.
void portable_mul_ghash(Block& value, const Block* h, const Byte* data,
                        std::size_t blocks) noexcept {
    auto y1 = load_be64(value.data());
    auto y0 = load_be64(value.data() + 8);
    const auto h1 = load_be64(h[0].data()), h0 = load_be64(h[0].data() + 8);
    const auto h0r = reverse_bits(h0), h1r = reverse_bits(h1);
    const auto h2 = h0 ^ h1, h2r = h0r ^ h1r;
    for (; blocks; --blocks, data += 16) {
        y1 ^= load_be64(data);
        y0 ^= load_be64(data + 8);
        const auto y0r = reverse_bits(y0), y1r = reverse_bits(y1);
        const auto y2 = y0 ^ y1, y2r = y0r ^ y1r;
        const auto z0 = multiply_low(y0, h0), z1 = multiply_low(y1, h1);
        const auto z2 = multiply_low(y2, h2) ^ z0 ^ z1;
        const auto z0h = multiply_low(y0r, h0r), z1h = multiply_low(y1r, h1r);
        const auto z2h = multiply_low(y2r, h2r) ^ z0h ^ z1h;
        std::uint64_t v0 = z0, v1 = (reverse_bits(z0h) >> 1) ^ z2;
        std::uint64_t v2 = z1 ^ (reverse_bits(z2h) >> 1), v3 = reverse_bits(z1h) >> 1;
        v3 = (v3 << 1) | (v2 >> 63);
        v2 = (v2 << 1) | (v1 >> 63);
        v1 = (v1 << 1) | (v0 >> 63);
        v0 <<= 1;
        v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
        v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
        v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
        v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
        y0 = v2;
        y1 = v3;
    }
    store_be64(value.data(), y1);
    store_be64(value.data() + 8, y0);
}

} // namespace mkv::detail
