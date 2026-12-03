// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_X86_SPREAD_KEY_HPP_Rk2pVd
#define INCLUDED_ARCH_X86_SPREAD_KEY_HPP_Rk2pVd
#include "arch/x86/vector_operators.hpp"
#include "common/compiler.hpp"
#include "mkv128/mkv128.hpp"

#include <tmmintrin.h>

namespace mkv::detail {

// The 16 words of key ^ offset with each byte replicated, for make_wide_keys.
MKV_INLINE void spread_key_ssse3(const Block& key, const Block& offset,
                                 std::uint32_t* out) noexcept {
    const auto bytes =
        _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(key.data())),
                      _mm_loadu_si128(reinterpret_cast<const __m128i*>(offset.data())));
    const auto index = _mm_setr_epi8(0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3);
    for (unsigned q = 0; q < 4; ++q)
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 4 * q),
                         _mm_shuffle_epi8(bytes, _mm_add_epi8(index, _mm_set1_epi8(char(4 * q)))));
}

} // namespace mkv::detail

#endif // INCLUDED_ARCH_X86_SPREAD_KEY_HPP_Rk2pVd
