// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The AVX-512 VBMI backend: 64-block batches whose S-box is the whole
// 256-byte table in four registers, looked up with two two-register byte
// permutes (_mm512_permutex2var_epi8) and a blend on the top bit, and whose
// xtime is one GF2P8AFFINEQB.
#include "arch/block_planes.hpp"
#include "arch/prefix_planes.hpp"
#include "arch/x86/gfni_matrix.hpp"
#include "arch/x86/kernels.hpp"
#include "arch/x86/spread_key.hpp"
#include "arch/x86/vector_operators.hpp"

#include <immintrin.h>

namespace mkv::detail {
namespace {

constexpr std::array<Byte, 256> make_sbox_table() {
    std::array<Byte, 256> result{};
    for (unsigned i = 0; i < result.size(); ++i)
        result[i] = sbox(static_cast<Byte>(i)) ^ 1;
    return result;
}

alignas(64) constexpr auto sbox_table = make_sbox_table();

// The inverse of the same S-box without its offset.
constexpr std::array<Byte, 256> make_inverse_sbox_table() {
    std::array<Byte, 256> result{};
    for (unsigned i = 0; i < result.size(); ++i)
        result[i] = inverse_sbox(static_cast<Byte>(i ^ 1));
    return result;
}

alignas(64) constexpr auto inverse_sbox_table = make_inverse_sbox_table();

struct Vbmi {
    using Vector = __m512i;
    static constexpr unsigned width = 64;
    static constexpr bool xtime_offset = false;

    static Vector byte(int b) { return _mm512_set1_epi8(static_cast<char>(b)); }

    static Vector key(const std::uint32_t* p) { return _mm512_set1_epi32(static_cast<int>(*p)); }

    static void spread_key(const Block& key, const Block& offset, std::uint32_t* out) {
        spread_key_ssse3(key, offset, out);
    }

    static Vector add(Vector a, Vector b) { return _mm512_add_epi8(a, b); }

    static Vector load_lanes(const Byte* data) { return _mm512_load_si512(data); }

    // high + 1 in lanes where byte0 wrapped around below low, high elsewhere.
    static Vector carry_plane(Vector byte0, Vector low, unsigned high) {
        const auto base = byte(static_cast<int>(high));
        return _mm512_mask_add_epi8(base, _mm512_cmplt_epu8_mask(byte0, low), base, byte(1));
    }

    // The S-box table in four registers, and the xtime matrix, for the whole
    // batch. The empty asm keeps the compiler from re-loading them; MSVC has
    // no inline assembly and goes without.
    Vector box0, box1, box2, box3, xtime_matrix_;

    MKV_INLINE explicit Vbmi(const Byte* table = sbox_table.data())
        : box0(load_lanes(table)), box1(load_lanes(table + 64)), box2(load_lanes(table + 128)),
          box3(load_lanes(table + 192)),
          xtime_matrix_(_mm512_set1_epi64(static_cast<long long>(xtime_matrix))) {
#ifdef MKV_GNU_COMPATIBLE
        asm("" : "+v"(box0), "+v"(box1), "+v"(box2), "+v"(box3), "+v"(xtime_matrix_));
#endif
    }

    MKV_INLINE Vector xtime(Vector x) const {
        return _mm512_gf2p8affine_epi64_epi8(x, xtime_matrix_, 0);
    }

    MKV_INLINE Vector substitute(Vector x) const {
        // Each permute uses the low seven bits within one pair of registers.
        // The top bit chooses the half using a mask register. Two masked
        // VPERMI2B into x would avoid the table copies that VPERMT2B needs,
        // but llvm-mca predicts it slower on Sapphire and Granite Rapids,
        // where the permutes are three micro-ops and the copies are free.
        const auto low = _mm512_permutex2var_epi8(box0, x, box1);
        const auto high = _mm512_permutex2var_epi8(box2, x, box3);
        return _mm512_mask_blend_epi8(_mm512_movepi8_mask(x), low, high);
    }

    template <unsigned Group, bool High> static Vector unpack(Vector a, Vector b) {
        if constexpr (Group == 1)
            return High ? _mm512_unpackhi_epi8(a, b) : _mm512_unpacklo_epi8(a, b);
        else if constexpr (Group == 2)
            return High ? _mm512_unpackhi_epi16(a, b) : _mm512_unpacklo_epi16(a, b);
        else if constexpr (Group == 4)
            return High ? _mm512_unpackhi_epi32(a, b) : _mm512_unpacklo_epi32(a, b);
        else
            return High ? _mm512_unpackhi_epi64(a, b) : _mm512_unpacklo_epi64(a, b);
    }

    static Vector load_row(const Byte* in) {
        const auto block = [in](unsigned i) {
            return _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + 256 * i));
        };
        const auto low = _mm256_inserti128_si256(_mm256_castsi128_si256(block(0)), block(1), 1);
        const auto high = _mm256_inserti128_si256(_mm256_castsi128_si256(block(2)), block(3), 1);
        return _mm512_inserti64x4(_mm512_castsi256_si512(low), high, 1);
    }

    static void store_row(Byte* out, Vector x) {
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out), _mm512_castsi512_si128(x));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 256), _mm512_extracti32x4_epi32(x, 1));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 512), _mm512_extracti32x4_epi32(x, 2));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + 768), _mm512_extracti32x4_epi32(x, 3));
    }

    static void xor_row(Byte* out, const Byte* in, Vector x) {
        const auto write = [](Byte* dest, const Byte* source, __m128i stream) {
            const auto block = _mm_loadu_si128(reinterpret_cast<const __m128i*>(source));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dest), block ^ stream);
        };
        write(out, in, _mm512_castsi512_si128(x));
        write(out + 256, in + 256, _mm512_extracti32x4_epi32(x, 1));
        write(out + 512, in + 512, _mm512_extracti32x4_epi32(x, 2));
        write(out + 768, in + 768, _mm512_extracti32x4_epi32(x, 3));
    }
};

// The Ops of the inverse batch: the same permutes on the inverse table.
struct VbmiInverse : Vbmi {
    MKV_INLINE VbmiInverse() : Vbmi(inverse_sbox_table.data()) {}

    MKV_INLINE Vector inverse_substitute(Vector y) const { return substitute(y); }
};

} // namespace

void vbmi_prefix_ctr64(const Block* keys, const Iv96&, const Block& prefix, std::uint32_t counter,
                       Byte* out, const Byte* in) noexcept {
    prefix_ctr_from_keys<Vbmi>(keys, prefix, counter, out, in);
}

void vbmi_lanes_ctr64(const std::uint32_t* wide, const Block* prefixes, const Byte* counters,
                      Byte* out) noexcept {
    lanes_ctr(Vbmi(), wide, prefixes, counters, out);
}

void vbmi_wide_ctr64(const std::uint32_t* wide, const Block& prefix, std::uint32_t counter,
                     Byte* out, const Byte* in) noexcept {
    prefix_ctr(Vbmi(), wide, prefix, counter, out, in);
}

// Tails of three blocks or more take a batch of 64 (1,606 cycles against
// 725 per single block in llvm-mca's Granite Rapids model).
void vbmi_blocks64(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                   const UnitTweaks* tweak) noexcept {
    blocks_in_planes<Vbmi, 3, ssse3_block>(keys, in, out, count, tweak);
}

// Final runs pad from three blocks, as for encryption.
void vbmi_inverse_blocks64(const Block* keys, const Block*, const Byte* in, Byte* out,
                           std::size_t count, const UnitTweaks* tweak) noexcept {
    inverse_blocks_in_planes<VbmiInverse, 3, ssse3_inverse_block>(keys, in, out, count, tweak);
}

} // namespace mkv::detail
