// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The AVX2 backend: 32-block byte-sliced batches with a PSHUFB S-box like
// shuffle_sbox.hpp's but with fewer micro-ops, an xtime that leaves a
// constant offset (see LfsrOffset), and kernels of 2 to 8 blocks that run
// the SSSE3 single-block layout in each 128-bit lane, for short CTR runs,
// nonce prefixes and the key schedule.
#include "arch/block_planes.hpp"
#include "arch/inverse_sbox.hpp"
#include "arch/prefix_planes.hpp"
#include "arch/x86/avx2_ops.hpp"
#include "arch/x86/kernels.hpp"
#include "common/compiler.hpp"

namespace mkv::detail {
namespace {

// Tables for the AVX2-only S-box below, broadcast to both 128-bit lanes so
// that each one is a single 32-byte load.
struct WideTables {
    alignas(32) Byte log1[32], log13[32], exp1[32], exp11_high[32], inverse[32], inverse_high[32];

    constexpr WideTables() : log1{}, log13{}, exp1{}, exp11_high{}, inverse{}, inverse_high{} {
        for (unsigned i = 0; i < 32; ++i) {
            const unsigned j = i & 15;
            log1[i] = sbox_tables.log1[j];
            log13[i] = sbox_tables.log13[j];
            exp1[i] = sbox_tables.exp1[j];
            exp11_high[i] = static_cast<Byte>(sbox_tables.exp11[j] << 4);
            inverse[i] = sbox_tables.inverse[j];
            inverse_high[i] = static_cast<Byte>(sbox_tables.inverse[j] << 4);
        }
    }
};

alignas(32) constexpr WideTables wide_tables{};

MKV_INLINE __m256i load32(const Byte* p) {
    return _mm256_load_si256(reinterpret_cast<const __m256i*>(p));
}

// The six S-box tables and the LFSR reduction table, loaded once per batch.
// The empty asm hides their constant values from the compiler so that it
// keeps them in registers instead of re-loading each one before every use.
// MSVC has no inline assembly and goes without.
struct SboxRegisters {
    __m256i log1, log13, exp1, exp11_high, inverse, inverse_high, reduction;

    MKV_INLINE SboxRegisters()
        : log1(load32(wide_tables.log1)), log13(load32(wide_tables.log13)),
          exp1(load32(wide_tables.exp1)), exp11_high(load32(wide_tables.exp11_high)),
          inverse(load32(wide_tables.inverse)), inverse_high(load32(wide_tables.inverse_high)),
          reduction(_mm256_set1_epi8(0x2b)) {
#ifdef MKV_GNU_COMPATIBLE
        asm(""
            : "+x"(log1), "+x"(log13), "+x"(exp1), "+x"(exp11_high), "+x"(inverse),
              "+x"(inverse_high), "+x"(reduction));
#endif
    }
};

// Same function as detail::substitute<Avx2> (the S-box without its 0x01
// output offset) in 19 vector micro-ops (20 with the key XOR) instead of 24:
// - the high-nibble tables are pre-shifted, so no shift or OR per half;
// - with h = 13 log a + log b, the low half uses (h mod 15) + 13 log a,
//   since 26 = 11 mod 15; that replaces a third log-table lookup;
// - a or b is zero exactly when h has its top bit set (log 0 is 0xc0 and
//   the adds saturate). Then both products are zero and the output is
//   inverse(a) | inverse(b) << 4, so one VPBLENDVB keyed on h handles both
//   zero cases.
MKV_INLINE __m256i sbox(__m256i x, __m256i mask, const SboxRegisters& t) {
    const auto b = _mm256_and_si256(x, mask);
    const auto a = _mm256_and_si256(_mm256_srli_epi16(x, 4), mask);
    const auto a_log13 = _mm256_shuffle_epi8(t.log13, a);
    const auto high_log = _mm256_adds_epu8(a_log13, _mm256_shuffle_epi8(t.log1, b));
    const auto high_index = _mm256_min_epu8(high_log, _mm256_sub_epi8(high_log, mask));
    const auto low_log = _mm256_adds_epu8(high_index, a_log13);
    const auto low_index = _mm256_min_epu8(low_log, _mm256_sub_epi8(low_log, mask));
    const auto product = _mm256_or_si256(_mm256_shuffle_epi8(t.exp1, low_index),
                                         _mm256_shuffle_epi8(t.exp11_high, high_index));
    const auto inverse =
        _mm256_or_si256(_mm256_shuffle_epi8(t.inverse, a), _mm256_shuffle_epi8(t.inverse_high, b));
    return _mm256_blendv_epi8(product, inverse, high_log);
}

// The AVX2 S-box and LFSR step for prefix_ctr. xtime is multiplication by x
// up to a constant: x * f ^ 0x2b. PSHUFB of a uniform 0x2b table yields 0x2b
// where the top bit of f is clear, so this takes three micro-ops instead of
// four. The constant passes through the linear word LFSR to a fixed offset,
// which make_wide_keys folds into the second key of each round.
//
// Group is the number of words that each round interleaves: four on
// most CPUs, two on Skylake-derived Intel cores, where byte shuffles have
// one port. Two words took 4.5% fewer cycles on an i7-8700 and 4.4% more
// on Zen 3+.
template <unsigned Group> struct Avx2Prefix : Avx2 {
    static constexpr bool xtime_offset = true;
    static constexpr unsigned group = Group;
    Vector mask = _mm256_set1_epi8(15);
    SboxRegisters box;

    MKV_INLINE Vector substitute(Vector x) const { return sbox(x, mask, box); }

    MKV_INLINE Vector xtime(Vector f) const {
        return _mm256_add_epi8(f, f) ^ _mm256_shuffle_epi8(box.reduction, f);
    }
};

// The inverse S-box tables, with the high-nibble ones shifted, as SboxRegisters
// holds the forward ones.
struct InverseTables {
    Block log1{}, log2{}, log4{}, exp7{}, exp7_high{}, inverse{}, inverse_high{};

    constexpr InverseTables() {
        const auto& t = inverse_sbox_tables;
        log1 = t.log1;
        log2 = t.log2;
        log4 = t.log4;
        exp7 = t.exp7;
        inverse = t.inverse;
        for (unsigned i = 0; i < 16; ++i) {
            exp7_high[i] = static_cast<Byte>(t.exp7[i] << 4);
            inverse_high[i] = static_cast<Byte>(t.inverse[i] << 4);
        }
    }
};

alignas(16) constexpr InverseTables inverse_tables{};

struct InverseSboxRegisters256 {
    __m256i log1, log2, log4, exp7, exp7_high, inverse, inverse_high;

    MKV_INLINE InverseSboxRegisters256()
        : log1(Avx2::table(inverse_tables.log1)), log2(Avx2::table(inverse_tables.log2)),
          log4(Avx2::table(inverse_tables.log4)), exp7(Avx2::table(inverse_tables.exp7)),
          exp7_high(Avx2::table(inverse_tables.exp7_high)),
          inverse(Avx2::table(inverse_tables.inverse)),
          inverse_high(Avx2::table(inverse_tables.inverse_high)) {}
};

// The inverse S-box without the 0x01 offset, like sbox: for output nibbles
// H and L, h = log L + 4 log H and l = 2 log L + log H index exp7 after the
// reduction mod 15. A saturated sum has its top bit set exactly when L or H
// is zero (log 0 is 0xc0). Then both products are zero and the input is
// L^14 << 4 | H^14 (one of them zero), so one VPBLENDVB keyed on h handles
// both zero cases.
MKV_INLINE __m256i avx2_inverse_sbox(__m256i y, __m256i mask, const InverseSboxRegisters256& t) {
    const auto low = _mm256_and_si256(y, mask);
    const auto high = _mm256_and_si256(_mm256_srli_epi16(y, 4), mask);
    const auto h =
        _mm256_adds_epu8(_mm256_shuffle_epi8(t.log1, low), _mm256_shuffle_epi8(t.log4, high));
    const auto l =
        _mm256_adds_epu8(_mm256_shuffle_epi8(t.log2, low), _mm256_shuffle_epi8(t.log1, high));
    const auto h_index = _mm256_min_epu8(h, _mm256_sub_epi8(h, mask));
    const auto l_index = _mm256_min_epu8(l, _mm256_sub_epi8(l, mask));
    const auto product = _mm256_or_si256(_mm256_shuffle_epi8(t.exp7, l_index),
                                         _mm256_shuffle_epi8(t.exp7_high, h_index));
    const auto zero_case = _mm256_or_si256(_mm256_shuffle_epi8(t.inverse_high, low),
                                           _mm256_shuffle_epi8(t.inverse, high));
    return _mm256_blendv_epi8(product, zero_case, h);
}

// The Ops of the inverse batch, with the LFSR step of the forward one, and
// the same for Skylake-derived cores with the inverse rounds in groups
// of Group words.
template <unsigned Group> struct SkylakeInverse : Avx2Prefix<2> {
    static constexpr unsigned inverse_group = Group;
    InverseSboxRegisters256 inverse;

    MKV_INLINE Vector inverse_substitute(Vector y) const {
        return avx2_inverse_sbox(y, mask, inverse);
    }
};

struct Avx2Inverse : Avx2Prefix<4> {
    InverseSboxRegisters256 inverse;

    MKV_INLINE Vector inverse_substitute(Vector y) const {
        return avx2_inverse_sbox(y, mask, inverse);
    }
};

// round_before_xwords on two blocks, one per 128-bit lane, in the SSSE3
// single-block layout: the four words of a block side by side. The key
// schedule uses the canonical S-box; the CTR kernels take folded keys.
template <bool Canonical>
MKV_INLINE __m256i round_before_xwords2(__m256i x, __m256i first, __m256i second,
                                        const SboxRegisters& t) {
    const auto mask = _mm256_set1_epi8(15);
    const auto offset = _mm256_set1_epi8(Canonical ? 1 : 0);
    x = sbox(x ^ first, mask, t) ^ offset;
    x = _mm256_shuffle_epi8(x, _mm256_broadcastsi128_si256(_mm_setr_epi8(
                                   0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14)));
    const auto index = _mm256_broadcastsi128_si256(
        _mm_setr_epi8(0, 0, 0, 0, 4, 4, 4, 4, 8, 8, 8, 8, 12, 12, 12, 12));
    const auto step = _mm256_set1_epi8(1);
    auto a = _mm256_shuffle_epi8(x, index);
    auto b = _mm256_shuffle_epi8(x, _mm256_add_epi8(index, step));
    auto c = _mm256_shuffle_epi8(x, _mm256_add_epi8(index, _mm256_add_epi8(step, step)));
    auto d = _mm256_shuffle_epi8(x, _mm256_add_epi8(index, _mm256_set1_epi8(3)));
    for (unsigned i = 0; i < 4; ++i) {
        const auto feedback = b ^ d;
        const auto reduction =
            _mm256_set1_epi8(0x2b) & _mm256_cmpgt_epi8(_mm256_setzero_si256(), feedback);
        const auto next = a ^ c ^ d ^ _mm256_add_epi8(feedback, feedback) ^ reduction;
        a = b;
        b = c;
        c = d;
        d = next;
    }
    // Pick one byte of each replicated word component.
    x = _mm256_blend_epi16(_mm256_blendv_epi8(a, b, _mm256_set1_epi32(0xff00)),
                           _mm256_blendv_epi8(c, d, _mm256_set1_epi32(-16777216)), 0xaa);
    return sbox(x ^ second, mask, t) ^ offset;
}

template <bool Canonical>
MKV_INLINE __m256i round_function2(__m256i x, __m256i first, __m256i second,
                                   const SboxRegisters& t) {
    x = round_before_xwords2<Canonical>(x, first, second, t);
    auto sum = x ^ _mm256_shuffle_epi32(x, 0x4e);
    sum ^= _mm256_shuffle_epi32(sum, 0xb1);
    return x ^ sum;
}

// prepare_prefix on two nonces, one per lane: the first round of words
// 0..2, and the second of word 3 after XWords.
MKV_INLINE __m256i prefix2(__m256i counter0, __m256i k0, __m256i k1, __m256i k2, __m256i k3,
                           const SboxRegisters& t) {
    const auto cached = round_before_xwords2<false>(counter0, k0, k1, t);
    const auto sum = cached ^ _mm256_srli_si256(cached, 4) ^ _mm256_srli_si256(cached, 8);
    const auto next = round_before_xwords2<false>(_mm256_slli_si256(sum, 12), k2, k3, t);
    return _mm256_blend_epi32(cached, next, 0x88);
}

// Up to 2 * Registers counter blocks in the single-block layout, two per
// register. The registers are independent, so their latency-bound round
// chains overlap, unlike the single-block function. The engine uses them for
// runs too short to fill a 32-block batch.
template <unsigned Registers>
void small_ctr(const Block* keys, const Iv96& nonce, std::uint32_t counter, Byte* out,
               const Byte* in) noexcept {
    const SboxRegisters t;
    __m256i x[Registers];
    for (unsigned j = 0; j < Registers; ++j) {
        const auto low = counter_block(nonce, counter + 2 * j);
        const auto high = counter_block(nonce, counter + 2 * j + 1);
        x[j] = _mm256_loadu2_m128i(reinterpret_cast<const __m128i*>(high.data()),
                                   reinterpret_cast<const __m128i*>(low.data()));
    }
    const auto key = [keys](unsigned r) {
        return _mm256_broadcastsi128_si256(
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys[r].data())));
    };
    for (unsigned r = 0; r < 18; r += 2) {
        const auto first = key(r), second = key(r + 1);
        MKV_UNROLL
        for (unsigned j = 0; j < Registers; ++j)
            x[j] = round_function2<false>(x[j], first, second, t);
    }
    const auto last = key(18);
    for (unsigned j = 0; j < Registers; ++j) {
        auto stream = x[j] ^ last;
        auto* dest = reinterpret_cast<__m128i*>(out + 32 * j);
        if (in) {
            const auto* source = reinterpret_cast<const __m128i*>(in + 32 * j);
            stream ^= _mm256_loadu2_m128i(source + 1, source);
        }
        _mm256_storeu2_m128i(dest + 1, dest, stream);
    }
}

} // namespace

void avx2_ctr2(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter, Byte* out,
               const Byte* in) noexcept {
    small_ctr<1>(keys, nonce, counter, out, in);
}

void avx2_ctr4(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter, Byte* out,
               const Byte* in) noexcept {
    small_ctr<2>(keys, nonce, counter, out, in);
}

void avx2_ctr6(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter, Byte* out,
               const Byte* in) noexcept {
    small_ctr<3>(keys, nonce, counter, out, in);
}

void avx2_ctr8(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter, Byte* out,
               const Byte* in) noexcept {
    small_ctr<4>(keys, nonce, counter, out, in);
}

// Runs of at least this many nonces take a batch of 32 in byte planes,
// padded if needed; shorter ones go four at a time in two registers. On
// Zen 3+ a batch took about 135 ns for any count, four nonces 60 ns and
// five to eight about 130; on the P-cores of a Core i9-14900 a batch took 92
// ns, four nonces 38 and five to eight 75.
constexpr std::size_t prefixes_min_planes = 9;

void avx2_prepare_prefixes(const Block* keys, const Iv96* nonces, Block* prefixes,
                           std::size_t count) noexcept {
    const auto done =
        prefixes_in_batches<Avx2Prefix<4>, prefixes_min_planes>(keys, nonces, prefixes, count);
    nonces += done;
    prefixes += done;
    count -= done;
    if (!count)
        return;
    const SboxRegisters t;
    const auto key = [keys](unsigned r) {
        return _mm256_broadcastsi128_si256(
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys[r].data())));
    };
    const auto k0 = key(0), k1 = key(1), k2 = key(2), k3 = key(3);
    // Four nonces in two registers at a time; the last group repeats its
    // last nonce.
    for (std::size_t base = 0; base < count; base += 4) {
        Block blocks[4];
        for (unsigned j = 0; j < 4; ++j)
            blocks[j] = counter_block(nonces[std::min(base + j, count - 1)], 0);
        const auto load2 = [&](unsigned j) {
            return _mm256_loadu2_m128i(reinterpret_cast<const __m128i*>(blocks[j + 1].data()),
                                       reinterpret_cast<const __m128i*>(blocks[j].data()));
        };
        const auto a = prefix2(load2(0), k0, k1, k2, k3, t);
        const auto b = prefix2(load2(2), k0, k1, k2, k3, t);
        alignas(32) Block out[4];
        _mm256_store_si256(reinterpret_cast<__m256i*>(out[0].data()), a);
        _mm256_store_si256(reinterpret_cast<__m256i*>(out[2].data()), b);
        for (unsigned j = 0; j < 4 && base + j < count; ++j)
            prefixes[base + j] = out[j];
    }
}

void avx2_double_round(const Block* first, Block* states) noexcept {
    const SboxRegisters t;
    const auto load2 = [](const Block* blocks) {
        return _mm256_loadu2_m128i(reinterpret_cast<const __m128i*>(blocks[1].data()),
                                   reinterpret_cast<const __m128i*>(blocks[0].data()));
    };
    const auto zero = _mm256_setzero_si256();
    auto x = round_function2<true>(load2(states), load2(first), zero, t);
    x = round_function2<true>(x, zero, zero, t);
    _mm256_storeu2_m128i(reinterpret_cast<__m128i*>(states[1].data()),
                         reinterpret_cast<__m128i*>(states[0].data()), x);
}

void avx2_wide_keys(const Block* keys, std::uint32_t* wide) noexcept {
    make_wide_keys<Avx2Prefix<4>>(keys, wide);
}

void avx2_wide_ctr32(const std::uint32_t* wide, const Block& prefix, std::uint32_t counter,
                     Byte* out, const Byte* in) noexcept {
    prefix_ctr(Avx2Prefix<4>(), wide, prefix, counter, out, in);
}

void avx2_lanes_ctr32(const std::uint32_t* wide, const Block* prefixes, const Byte* counters,
                      Byte* out) noexcept {
    lanes_ctr(Avx2Prefix<4>(), wide, prefixes, counters, out);
}

void avx2_prefix_ctr32(const Block* keys, const Iv96&, const Block& prefix, std::uint32_t counter,
                       Byte* out, const Byte* in) noexcept {
    prefix_ctr_from_keys<Avx2Prefix<4>>(keys, prefix, counter, out, in);
}

void skylake_wide_ctr32(const std::uint32_t* wide, const Block& prefix, std::uint32_t counter,
                        Byte* out, const Byte* in) noexcept {
    prefix_ctr(Avx2Prefix<2>(), wide, prefix, counter, out, in);
}

void skylake_lanes_ctr32(const std::uint32_t* wide, const Block* prefixes, const Byte* counters,
                         Byte* out) noexcept {
    lanes_ctr(Avx2Prefix<2>(), wide, prefixes, counters, out);
}

void skylake_prefix_ctr32(const Block* keys, const Iv96&, const Block& prefix,
                          std::uint32_t counter, Byte* out, const Byte* in) noexcept {
    prefix_ctr_from_keys<Avx2Prefix<2>>(keys, prefix, counter, out, in);
}

// Tails of five blocks or more take a batch of 32: on Zen 3+, a padded
// batch with its key replication took 2,540 cycles against 528 per SSSE3
// single block, and on the P-cores of a Core i9-14900 537 ns against 105.
// Skylake-derived cores pad from six (see skylake_inverse_blocks32).
void avx2_blocks32(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                   const UnitTweaks* tweak) noexcept {
    blocks_in_planes<Avx2Prefix<4>, 5, ssse3_block>(keys, in, out, count, tweak);
}

void skylake_blocks32(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                      const UnitTweaks* tweak) noexcept {
    blocks_in_planes<Avx2Prefix<2>, 6, ssse3_block>(keys, in, out, count, tweak);
}

// Final runs of five blocks or more take a padded inverse batch: on Zen 3+,
// it took 2,715 cycles against 2,966 for five SSSE3 single blocks.
void avx2_inverse_blocks32(const Block* keys, const Block*, const Byte* in, Byte* out,
                           std::size_t count, const UnitTweaks* tweak) noexcept {
    inverse_blocks_in_planes<Avx2Inverse, 5, ssse3_inverse_block>(keys, in, out, count, tweak);
}

// Skylake-derived cores pad from six blocks: on an i7-8700, a padded batch
// took 710 to 800 ns against 132 to 144 per single block, in both
// directions.
void skylake_inverse_blocks32(const Block* keys, const Block*, const Byte* in, Byte* out,
                              std::size_t count, const UnitTweaks* tweak) noexcept {
    inverse_blocks_in_planes<SkylakeInverse<2>, 6, ssse3_inverse_block>(keys, in, out, count,
                                                                        tweak);
}

// Exhaustive check of the AVX2 S-box against the reference definition.
bool avx2_sbox_selftest() noexcept {
    const auto mask = _mm256_set1_epi8(15);
    const SboxRegisters tables;
    for (unsigned base = 0; base < 256; base += 32) {
        alignas(32) Byte in[32], out[32];
        for (unsigned i = 0; i < 32; ++i)
            in[i] = static_cast<Byte>(base + i);
        _mm256_store_si256(reinterpret_cast<__m256i*>(out), sbox(load32(in), mask, tables));
        for (unsigned i = 0; i < 32; ++i)
            if (out[i] != static_cast<Byte>(detail::sbox(in[i]) ^ 1))
                return false;
    }
    return true;
}

} // namespace mkv::detail
