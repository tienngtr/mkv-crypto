// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_X86_SHUFFLE_SBOX_HPP_MIF5vV
#define INCLUDED_ARCH_X86_SHUFFLE_SBOX_HPP_MIF5vV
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
