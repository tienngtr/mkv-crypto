// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The SSSE3 backend: single blocks in one register each (the single-block
// layout that the other SIMD backends copy) and 16-block byte-sliced
// batches, both with the PSHUFB S-box of shuffle_sbox.hpp.
//
// With only 16 registers and two-operand instructions, Clang's forced
// unrolling of the shared kernel spills: the 16-block batch took 3,500
// cycles with it and 2,770 without on Zen 3+ (2,990 before the kernel was
// shared). GCC is unaffected.
#define MKV_NO_UNROLL
#include "arch/block_planes.hpp"
#include "arch/inverse_sbox.hpp"
#include "arch/prefix_planes.hpp"
#include "arch/x86/shuffle_sbox.hpp"
#include "arch/x86/spread_key.hpp"

namespace mkv::detail {
namespace {

struct Sse {
    using Vector = __m128i;

    static Vector equal(Vector a, Vector b) { return _mm_cmpeq_epi8(a, b); }

    static Vector add(Vector a, Vector b) { return _mm_add_epi8(a, b); }

    static Vector adds(Vector a, Vector b) { return _mm_adds_epu8(a, b); }

    static Vector sub(Vector a, Vector b) { return _mm_sub_epi8(a, b); }

    static Vector min(Vector a, Vector b) { return _mm_min_epu8(a, b); }

    static Vector shuffle(Vector a, Vector b) { return _mm_shuffle_epi8(a, b); }

    static Vector byte(int b) { return _mm_set1_epi8(static_cast<char>(b)); }

    static Vector shr4(Vector x) { return _mm_srli_epi16(x, 4); }

    static Vector shl4(Vector x) { return _mm_slli_epi16(x, 4); }

    static Vector table(const Block& t) {
        return _mm_load_si128(reinterpret_cast<const __m128i*>(t.data()));
    }

    static constexpr unsigned width = 16;
    static constexpr bool xtime_offset = false;

    static Vector key(const std::uint32_t* p) { return _mm_set1_epi32(static_cast<int>(*p)); }

    static void spread_key(const Block& key, const Block& offset, std::uint32_t* out) {
        spread_key_ssse3(key, offset, out);
    }

    // high + 1 in lanes where byte0 wrapped around below low, high elsewhere.
    static Vector carry_plane(Vector byte0, Vector low, unsigned high) {
        return add(byte(static_cast<int>(high + 1)), equal(_mm_max_epu8(byte0, low), byte0));
    }

    static Vector substitute(Vector x) { return detail::substitute<Sse>(x); }

    static Vector xtime(Vector x) {
        return add(x, x) ^ (_mm_cmpgt_epi8(_mm_setzero_si128(), x) & byte(0x2b));
    }

    template <unsigned Group, bool High> static Vector unpack(Vector a, Vector b) {
        if constexpr (Group == 1)
            return High ? _mm_unpackhi_epi8(a, b) : _mm_unpacklo_epi8(a, b);
        else if constexpr (Group == 2)
            return High ? _mm_unpackhi_epi16(a, b) : _mm_unpacklo_epi16(a, b);
        else if constexpr (Group == 4)
            return High ? _mm_unpackhi_epi32(a, b) : _mm_unpacklo_epi32(a, b);
        else
            return High ? _mm_unpackhi_epi64(a, b) : _mm_unpacklo_epi64(a, b);
    }

    static Vector load_lanes(const Byte* data) {
        return _mm_load_si128(reinterpret_cast<const __m128i*>(data));
    }

    static Vector load_row(const Byte* in) {
        return _mm_loadu_si128(reinterpret_cast<const __m128i*>(in));
    }

    static void store_row(Byte* out, Vector x) {
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out), x);
    }

    static void xor_row(Byte* out, const Byte* in, Vector x) {
        const auto source = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in));
        store_row(out, source ^ x);
    }
};

// The Ops of the inverse batch.
struct SseInverse : Sse {
    InverseSboxRegisters<Sse> tables = load_inverse_sbox<Sse>();

    MKV_INLINE Vector inverse_substitute(Vector y) const { return inverse_sbox<Sse>(y, tables); }
};

__m128i load(const Block& block) {
    return _mm_loadu_si128(reinterpret_cast<const __m128i*>(block.data()));
}

// The single-block layout: one block per register. A round up to XWords:
// SubCells, then MixWords as a byte rotation of each word (PSHUFB), the
// bytes j of all words broadcast into a, b, c and d, four LFSR steps on all
// words at once and one byte of each picked back, then the second key and
// SubCells. Canonical keeps the S-box constant, for the key schedule.
template <bool Canonical = false>
__m128i round_before_xwords(__m128i x, __m128i first, __m128i second) {
    x = detail::substitute<Sse, Canonical>(x ^ first);
    x = _mm_shuffle_epi8(x, _mm_setr_epi8(0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14));
    const auto a_index = _mm_setr_epi8(0, 0, 0, 0, 4, 4, 4, 4, 8, 8, 8, 8, 12, 12, 12, 12);
    auto a = Sse::shuffle(x, a_index);
    auto b = Sse::shuffle(x, Sse::add(a_index, Sse::byte(1)));
    auto c = Sse::shuffle(x, Sse::add(a_index, Sse::byte(2)));
    auto d = Sse::shuffle(x, Sse::add(a_index, Sse::byte(3)));
    for (unsigned step = 0; step < 4; ++step) {
        auto feedback = b ^ d;
        auto reduction = Sse::byte(0x2b) & _mm_cmpgt_epi8(Sse::byte(0), feedback);
        auto next = a ^ c ^ d ^ (Sse::add(feedback, feedback) ^ reduction);
        a = b;
        b = c;
        c = d;
        d = next;
    }
    // Pick one byte of each replicated word component.
    x = (a & _mm_set1_epi32(0xff)) | (b & _mm_set1_epi32(0xff00)) | (c & _mm_set1_epi32(0xff0000)) |
        (d & _mm_set1_epi32(-16777216));
    return detail::substitute<Sse, Canonical>(x ^ second);
}

// A whole round: round_before_xwords, then XWords as two word shuffles.
template <bool Canonical = false> __m128i round_function(__m128i x, __m128i first, __m128i second) {
    x = round_before_xwords<Canonical>(x, first, second);
    auto sum = x ^ _mm_shuffle_epi32(x, 0x4e);
    sum ^= _mm_shuffle_epi32(sum, 0xb1);
    return x ^ sum;
}

// The inverse of round_function with the same keys: XWords, which undoes itself,
// then round_before_xwords backwards: the LFSR steps run backwards (the dropped first
// element is next ^ b ^ c ^ xtime(a ^ c) for the new a, b and c) and the
// byte rotation reverses.
__m128i inverse_round_function(__m128i x, __m128i first, __m128i second,
                               const InverseSboxRegisters<Sse>& t) {
    auto sum = x ^ _mm_shuffle_epi32(x, 0x4e);
    sum ^= _mm_shuffle_epi32(sum, 0xb1);
    x = inverse_sbox<Sse>(x ^ sum, t) ^ second;
    const auto a_index = _mm_setr_epi8(0, 0, 0, 0, 4, 4, 4, 4, 8, 8, 8, 8, 12, 12, 12, 12);
    auto a = Sse::shuffle(x, a_index);
    auto b = Sse::shuffle(x, Sse::add(a_index, Sse::byte(1)));
    auto c = Sse::shuffle(x, Sse::add(a_index, Sse::byte(2)));
    auto d = Sse::shuffle(x, Sse::add(a_index, Sse::byte(3)));
    for (unsigned step = 0; step < 4; ++step) {
        const auto dropped = d ^ b ^ c ^ Sse::xtime(a ^ c);
        d = c;
        c = b;
        b = a;
        a = dropped;
    }
    x = (a & _mm_set1_epi32(0xff)) | (b & _mm_set1_epi32(0xff00)) | (c & _mm_set1_epi32(0xff0000)) |
        (d & _mm_set1_epi32(-16777216));
    x = _mm_shuffle_epi8(x, _mm_setr_epi8(0, 1, 2, 3, 7, 4, 5, 6, 10, 11, 8, 9, 13, 14, 15, 12));
    return inverse_sbox<Sse>(x, t) ^ first;
}

Block save(__m128i x) {
    Block result;
    _mm_storeu_si128(reinterpret_cast<__m128i*>(result.data()), x);
    return result;
}

} // namespace

Block prepare_prefix(const Block* keys, const Iv96& nonce) noexcept {
    auto cached =
        save(round_before_xwords(load(counter_block(nonce, 0)), load(keys[0]), load(keys[1])));
    Block next{};
    for (unsigned i = 0; i < 4; ++i)
        next[12 + i] = cached[i] ^ cached[4 + i] ^ cached[8 + i];
    next = save(round_before_xwords(load(next), load(keys[2]), load(keys[3])));
    for (unsigned i = 12; i < 16; ++i)
        cached[i] = next[i];
    return cached;
}

void ssse3_double_round(const Block* first, Block* states) noexcept {
    // Two independent latency-bound chains, which the CPU overlaps.
    const auto zero = _mm_setzero_si128();
    auto a = round_function<true>(load(states[0]), load(first[0]), zero);
    auto b = round_function<true>(load(states[1]), load(first[1]), zero);
    states[0] = save(round_function<true>(a, zero, zero));
    states[1] = save(round_function<true>(b, zero, zero));
}

Block ssse3_block(const Block* schedule, Block state) noexcept {
    auto x = load(state);
    for (unsigned round = 0; round < 18; round += 2)
        x = round_function(x, load(schedule[round]), load(schedule[round + 1]));
    return save(x ^ load(schedule[18]));
}

Block ssse3_inverse_block(const Block* schedule, Block state) noexcept {
    const auto t = load_inverse_sbox<Sse>();
    auto x = load(state) ^ load(schedule[18]);
    for (unsigned round = 18; round > 0; round -= 2)
        x = inverse_round_function(x, load(schedule[round - 2]), load(schedule[round - 1]), t);
    return save(x);
}

void ssse3_prefix_ctr16(const Block* keys, const Iv96&, const Block& prefix, std::uint32_t counter,
                        Byte* out, const Byte* in) noexcept {
    prefix_ctr_from_keys<Sse>(keys, prefix, counter, out, in);
}

void ssse3_wide_keys(const Block* keys, std::uint32_t* wide) noexcept {
    make_wide_keys<Sse>(keys, wide);
}

void ssse3_wide_ctr16(const std::uint32_t* wide, const Block& prefix, std::uint32_t counter,
                      Byte* out, const Byte* in) noexcept {
    prefix_ctr(Sse(), wide, prefix, counter, out, in);
}

void ssse3_lanes_ctr16(const std::uint32_t* wide, const Block* prefixes, const Byte* counters,
                       Byte* out) noexcept {
    lanes_ctr(Sse(), wide, prefixes, counters, out);
}

// Tails of six blocks or more take a batch of 16: on Zen 3+, a batch with
// its key replication took 3,080 cycles against 528 per single block.
void ssse3_blocks16(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                    const UnitTweaks* tweak) noexcept {
    blocks_in_planes<Sse, 6, ssse3_block>(keys, in, out, count, tweak);
}

// Final runs of six blocks or more take a padded inverse batch: on Zen 3+,
// it took about 3,100 cycles against 579 per single block.
void ssse3_inverse_blocks16(const Block* keys, const Block*, const Byte* in, Byte* out,
                            std::size_t count, const UnitTweaks* tweak) noexcept {
    inverse_blocks_in_planes<SseInverse, 6, ssse3_inverse_block>(keys, in, out, count, tweak);
}

} // namespace mkv::detail
