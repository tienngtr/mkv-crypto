// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_X86_PCLMUL_COMMON_HPP_q66UB0
#define INCLUDED_ARCH_X86_PCLMUL_COMMON_HPP_q66UB0
// GHASH arithmetic shared by the PCLMULQDQ and VPCLMULQDQ kernels, after the
// method of the Linux kernel's aes-gcm-avx10-x86_64.S:
// - Blocks are only byte-reflected. Then bit 127 of the integer is the
//   coefficient of x^0, and a carryless product of two values carries one
//   extra factor of x. The stored first power is H * x^-1 (key_power), and
//   every multiplication by a stored power consumes one such factor.
// - Products use Karatsuba (three multiplies). The kernel prefers schoolbook
//   multiplication, but here the Karatsuba middle term is corrected only
//   once per reduction, and both PCLMULQDQ and VPCLMULQDQ took fewer cycles
//   on Zen 3+ and in llvm-mca's Granite Rapids, Ice Lake and Zen 4 models.
// - Reduction folds the low 64 bits twice with one multiply each by the
//   reflected polynomial. It runs once per group of blocks, each multiplied
//   by its own power of H (aggregated reduction, as in Gueron and
//   Kounavis's Intel white paper on PCLMULQDQ and GCM).
#include "arch/x86/kernels.hpp"
#include "arch/x86/vector_operators.hpp"

#include <immintrin.h>

namespace mkv::detail::clmul {

using V = __m128i;

// Stored powers, highest first: powers[i] holds H^(stored_powers - i).
inline constexpr unsigned stored_powers = 8;

inline V load(const Byte* p) { return _mm_loadu_si128(reinterpret_cast<const V*>(p)); }

inline void store(Byte* p, V x) { _mm_storeu_si128(reinterpret_cast<V*>(p), x); }

inline V byte_swap() { return _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0); }

inline V load_reflected(const Byte* p) { return _mm_shuffle_epi8(load(p), byte_swap()); }

inline void store_reflected(Byte* p, V x) { store(p, _mm_shuffle_epi8(x, byte_swap())); }

// x^128 + x^7 + x^2 + x + 1 without its x^128 term, reflected.
inline V polynomial() { return _mm_set_epi64x(static_cast<long long>(0xc200000000000000), 1); }

// An unreduced sum of products: lo, the Karatsuba term (a_lo ^ a_hi) *
// (b_lo ^ b_hi) and hi. reduce subtracts lo and hi from the middle term.
struct Product {
    V lo, middle, hi;

    void add(const Product& other) {
        lo ^= other.lo;
        middle ^= other.middle;
        hi ^= other.hi;
    }
};

inline Product multiply(V a, V b) {
    return {
        _mm_clmulepi64_si128(a, b, 0x00),
        _mm_clmulepi64_si128(a ^ _mm_shuffle_epi32(a, 0x4e), b ^ _mm_shuffle_epi32(b, 0x4e), 0x00),
        _mm_clmulepi64_si128(a, b, 0x11)
    };
}

inline V reduce(const Product& p) {
    const auto g = polynomial();
    const auto middle = p.middle ^ p.lo ^ p.hi ^ _mm_shuffle_epi32(p.lo, 0x4e) ^
                        _mm_clmulepi64_si128(g, p.lo, 0x01);
    return p.hi ^ _mm_shuffle_epi32(middle, 0x4e) ^ _mm_clmulepi64_si128(g, middle, 0x01);
}

// H * x^-1 for a byte-reflected H: a 128-bit left shift, adding the
// polynomial when the top bit shifts out. The mask keeps it branch-free.
inline V key_power(V h) {
    const auto carry = _mm_srai_epi32(_mm_shuffle_epi32(h, 0xff), 31);
    const auto shifted =
        _mm_or_si128(_mm_slli_epi64(h, 1), _mm_slli_si128(_mm_srli_epi64(h, 63), 8));
    return shifted ^ (carry & polynomial());
}

} // namespace mkv::detail::clmul

#endif // INCLUDED_ARCH_X86_PCLMUL_COMMON_HPP_q66UB0
