// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_X86_SHUFFLE_SBOX_HPP_MIF5vV
#define INCLUDED_ARCH_X86_SHUFFLE_SBOX_HPP_MIF5vV
// The S-box from 16-entry PSHUFB lookups, in the vector permute style of
// Hamburg's vpaes, with logarithm and exponential tables of GF(16): with a
// and b the high and low nibbles, the low output nibble a^11 b is
// exp(11 log a + log b), and the high one a^8 b^11 = (a^13 b)^11 is
// exp11(13 log a + log b), which shares the lookup of log b. Saturating adds
// keep the marker for log 0 (0xc0) out of range so that PSHUFB returns zero,
// and the inverse table gives the zero cases. Canonical adds the constant
// 0x01.
#include "arch/x86/kernels.hpp"
#include "arch/x86/vector_operators.hpp"
#include "mkv128/sbox_tables.hpp"

#include <immintrin.h>

namespace mkv::detail {

template <class Ops, bool Canonical = false>
inline typename Ops::Vector substitute(typename Ops::Vector x) noexcept {
    const auto mask = Ops::byte(15);
    const auto a = Ops::shr4(x) & mask;
    const auto b = x & mask;
    const auto a_zero = Ops::equal(a, Ops::byte(0));
    const auto b_zero = Ops::equal(b, Ops::byte(0));
    const auto b_log = Ops::shuffle(Ops::table(sbox_tables.log1), b);
    const auto low_log = Ops::adds(Ops::shuffle(Ops::table(sbox_tables.log11), a), b_log);
    // 13 * 11 = 8 mod 15. The second exponential table avoids a second log of b.
    const auto high_log = Ops::adds(Ops::shuffle(Ops::table(sbox_tables.log13), a), b_log);
    const auto inv = Ops::table(sbox_tables.inverse);
    const auto low =
        Ops::shuffle(Ops::table(sbox_tables.exp1), Ops::min(low_log, Ops::sub(low_log, mask))) |
        (b_zero & Ops::shuffle(inv, a));
    const auto high =
        Ops::shuffle(Ops::table(sbox_tables.exp11), Ops::min(high_log, Ops::sub(high_log, mask))) |
        (a_zero & Ops::shuffle(inv, b));
    const auto result = low | Ops::shl4(high);
    if constexpr (Canonical)
        return result ^ Ops::byte(1);
    else
        return result;
}

} // namespace mkv::detail

#endif // INCLUDED_ARCH_X86_SHUFFLE_SBOX_HPP_MIF5vV
