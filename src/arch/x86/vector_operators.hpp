// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_X86_VECTOR_OPERATORS_HPP_r3Mw8T
#define INCLUDED_ARCH_X86_VECTOR_OPERATORS_HPP_r3Mw8T
// GCC and Clang treat __m128i, __m256i and __m512i as vectors with bitwise
// operators, and provide the two-address loads and stores of 128-bit
// halves. MSVC has neither, so this header defines them for MSVC only;
// other compilers keep their own.
//
// The functions are static: each file gets its own copy, compiled with that
// file's /arch option, so the linker can never pick an AVX2 copy for code
// that runs on CPUs without AVX2, even where a call is not inlined.

#include <immintrin.h>

#if defined(_MSC_VER) && !defined(__clang__)

// For each vector type: ^, &, | and their compound assignments, from the
// width's XOR, AND and OR intrinsics.
#define MKV_VECTOR_OPERATORS(Vector, xor_, and_, or_)                                              \
    static __forceinline Vector operator^(Vector a, Vector b) { return xor_(a, b); }               \
    static __forceinline Vector operator&(Vector a, Vector b) { return and_(a, b); }               \
    static __forceinline Vector operator|(Vector a, Vector b) { return or_(a, b); }                \
    static __forceinline Vector& operator^=(Vector& a, Vector b) { return a = xor_(a, b); }        \
    static __forceinline Vector& operator&=(Vector& a, Vector b) { return a = and_(a, b); }        \
    static __forceinline Vector& operator|=(Vector& a, Vector b) { return a = or_(a, b); }

MKV_VECTOR_OPERATORS(__m128i, _mm_xor_si128, _mm_and_si128, _mm_or_si128)
MKV_VECTOR_OPERATORS(__m256i, _mm256_xor_si256, _mm256_and_si256, _mm256_or_si256)
MKV_VECTOR_OPERATORS(__m512i, _mm512_xor_si512, _mm512_and_si512, _mm512_or_si512)

#undef MKV_VECTOR_OPERATORS

static __forceinline __m256i mkv_loadu2_m128i(const __m128i* high, const __m128i* low) {
    return _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_loadu_si128(low)),
                                   _mm_loadu_si128(high), 1);
}

static __forceinline void mkv_storeu2_m128i(__m128i* high, __m128i* low, __m256i x) {
    _mm_storeu_si128(low, _mm256_castsi256_si128(x));
    _mm_storeu_si128(high, _mm256_extracti128_si256(x, 1));
}

// Not every MSVC version declares these, and the macros take precedence
// over the ones that do.
#define _mm256_loadu2_m128i mkv_loadu2_m128i
#define _mm256_storeu2_m128i mkv_storeu2_m128i

#endif

#endif // INCLUDED_ARCH_X86_VECTOR_OPERATORS_HPP_r3Mw8T
