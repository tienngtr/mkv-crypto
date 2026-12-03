// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_COMMON_COMPILER_HPP_YkZosb
#define INCLUDED_COMMON_COMPILER_HPP_YkZosb
// Compiler-specific primitives used by the portable code. Each one has a
// GNU-compatible (GCC, Clang) implementation and a fallback for other
// compilers such as MSVC.

#include <cstddef>
#include <cstdint>
#include <cstring>

// MKV_INLINE forces inlining of a function; MKV_INLINE_LAMBDA goes after a
// lambda's parameter list to do the same for it.
#if defined(__GNUC__) || defined(__clang__)
#define MKV_GNU_COMPATIBLE 1
#define MKV_INLINE inline __attribute__((always_inline))
#define MKV_INLINE_LAMBDA __attribute__((always_inline))
#elif defined(_MSC_VER)
#define MKV_INLINE __forceinline
#define MKV_INLINE_LAMBDA
#else
#define MKV_INLINE inline
#define MKV_INLINE_LAMBDA
#endif

// Fully unrolls the next loop, so that array indices become constants and
// SIMD state stays in registers. Clang does not always do so by itself. GCC
// does, and the pragma made its x86 kernels slower. A source file that
// defines MKV_NO_UNROLL before its includes leaves unrolling to Clang.
#if defined(__clang__) && !defined(MKV_NO_UNROLL)
#define MKV_UNROLL _Pragma("clang loop unroll(full)")
#else
#define MKV_UNROLL
#endif

// Keeps the next loop rolled with GCC and Clang.
#ifdef MKV_GNU_COMPATIBLE
#define MKV_NO_LOOP_UNROLL _Pragma("GCC unroll 1")
#else
#define MKV_NO_LOOP_UNROLL
#endif

namespace mkv::detail {

// A value barrier, like BoringSSL's value_barrier_w: returns x unchanged
// while hiding its value from the optimizer, so that
// fixed-work mask arithmetic is not turned back into secret-dependent
// branches.
template <class T> MKV_INLINE T value_barrier(T x) noexcept {
#ifdef MKV_GNU_COMPATIBLE
    asm("" : "+r"(x));
    return x;
#else
    volatile T copy = x;
    return copy;
#endif
}

// Zeroes memory in a way the compiler cannot elide for dead objects. An empty
// range may have a null address, which memset must not receive.
inline void secure_zero(void* address, std::size_t size) noexcept {
#ifdef MKV_GNU_COMPATIBLE
    if (size == 0)
        return;
    std::memset(address, 0, size);
    asm volatile("" : : "r"(address) : "memory");
#else
    auto out = static_cast<volatile unsigned char*>(address);
    while (size--)
        *out++ = 0;
#endif
}

// Byte-order independent big-endian loads and stores. GCC and Clang compile
// these to a single load or store with a byte swap where available.
inline std::uint64_t load_be64(const std::uint8_t* bytes) noexcept {
    std::uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value = (value << 8) | bytes[i];
    return value;
}

inline void store_be64(std::uint8_t* bytes, std::uint64_t value) noexcept {
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = static_cast<std::uint8_t>(value >> (56 - 8 * i));
}

} // namespace mkv::detail

#endif // INCLUDED_COMMON_COMPILER_HPP_YkZosb
