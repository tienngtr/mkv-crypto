// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV128_SBOX_TABLES_HPP_d3Hq8T
#define INCLUDED_MKV128_SBOX_TABLES_HPP_d3Hq8T
// GF(16) log, exponential and inverse tables for the S-boxes built from
// 16-entry register table lookups (PSHUFB, TBL).
#include "mkv128/mkv128.hpp"

namespace mkv::detail {

struct SboxTables {
    Block log1{}, log11{}, log13{}, inverse{}, exp1{}, exp11{};

    constexpr SboxTables() {
        // A saturated sum and the subsequent subtraction of 15 both preserve
        // the high bit of a zero operand, so PSHUFB and TBL zero that product.
        log1[0] = log11[0] = log13[0] = 0xc0;
        Byte x = 1;
        for (unsigned e = 0; e < 15; ++e) {
            exp1[e] = x;
            exp11[e] = gf16_pow(x, 11);
            log1[x] = static_cast<Byte>(e);
            log11[x] = static_cast<Byte>((11 * e) % 15);
            log13[x] = static_cast<Byte>((13 * e) % 15);
            inverse[x] = gf16_pow(x, 14);
            x = gf16_mul(x, 2);
        }
    }
};

alignas(16) inline constexpr SboxTables sbox_tables{};

} // namespace mkv::detail

#endif // INCLUDED_MKV128_SBOX_TABLES_HPP_d3Hq8T
