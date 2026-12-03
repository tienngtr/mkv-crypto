// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_INVERSE_SBOX_HPP_Rw2pX9
#define INCLUDED_ARCH_INVERSE_SBOX_HPP_Rw2pX9
// The inverse S-box from 16-entry register table lookups (PSHUFB, TBL,
// i8x16.swizzle), for the inverse batches of the SIMD backends.
#include "common/compiler.hpp"
#include "mkv128/sbox_tables.hpp"

namespace mkv::detail {

// The inverse of the S-box without its 0x01 output offset, which the SIMD
// S-boxes omit. For an output with nibbles H and L, the input's high nibble
// is L^7 H^13 = exp(7 (log L + 4 log H)), or L^14 if H is 0, and its low
// nibble L^14 H^7 = exp(7 (2 log L + log H)), or H^14 if L is 0 (see
// inverse_sbox in mkv128.hpp). log 0 is 0xc0: a saturated sum with it, and
// that sum less 15, keep the high bit, which every lookup turns into zero,
// so the product vanishes in the zero cases.
struct InverseSboxTables {
    Block log1{}, log2{}, log4{}, inverse{}, exp7{};

    constexpr InverseSboxTables() {
        log1[0] = log2[0] = log4[0] = 0xc0;
        Byte x = 1;
        for (unsigned e = 0; e < 15; ++e) {
            log1[x] = static_cast<Byte>(e);
            log2[x] = static_cast<Byte>((2 * e) % 15);
            log4[x] = static_cast<Byte>((4 * e) % 15);
            exp7[e] = gf16_pow(sbox_tables.exp1[e], 7);
            inverse[x] = gf16_pow(x, 14);
            x = gf16_mul(x, 2);
        }
    }
};

alignas(16) inline constexpr InverseSboxTables inverse_sbox_tables{};

// The tables and constants in registers, loaded once per batch. It is a
// template of T rather than of the vector type, whose attributes a template
// argument would drop.
template <class T> struct InverseSboxRegisters {
    typename T::Vector log1, log2, log4, inverse, exp7, mask, zero;
};

// T provides the vector operations: shr4 and shl4 (shifts whose stray bits
// the masks remove), equal, adds (unsigned saturating), sub, min (unsigned)
// and shuffle (a 16-entry lookup that yields zero for indices with the high
// bit set).
template <class T>
MKV_INLINE typename T::Vector inverse_sbox(typename T::Vector y, const InverseSboxRegisters<T>& t) {
    const auto low = y & t.mask;
    const auto high = T::shr4(y) & t.mask;
    const auto low_log = T::shuffle(t.log1, low);
    const auto high_log = T::shuffle(t.log1, high);
    const auto h = T::adds(low_log, T::shuffle(t.log4, high));
    const auto l = T::adds(T::shuffle(t.log2, low), high_log);
    const auto high_out = T::shuffle(t.exp7, T::min(h, T::sub(h, t.mask))) |
                          (T::equal(high, t.zero) & T::shuffle(t.inverse, low));
    const auto low_out = T::shuffle(t.exp7, T::min(l, T::sub(l, t.mask))) |
                         (T::equal(low, t.zero) & T::shuffle(t.inverse, high));
    return low_out | T::shl4(high_out);
}

// The registers from T::table and T::byte.
template <class T> MKV_INLINE InverseSboxRegisters<T> load_inverse_sbox() {
    const auto& t = inverse_sbox_tables;
    return {T::table(t.log1), T::table(t.log2), T::table(t.log4), T::table(t.inverse),
            T::table(t.exp7), T::byte(15),      T::byte(0)};
}

} // namespace mkv::detail

#endif // INCLUDED_ARCH_INVERSE_SBOX_HPP_Rw2pX9
