#include "avx2_ops.hpp"
#include "byte_planes.hpp"

#include <cstring>

namespace mkv::detail {
namespace {
struct Avx : Avx2 {
    static Vector substitute(Vector x) { return detail::substitute<Avx2>(x); }
};

// Tables for the AVX2-only S-box below, broadcast to both 128-bit lanes so
// that each one is a single 32-byte load.
struct WideTables {
    alignas(32) Byte log1[32], log13[32], exp1[32], exp11_high[32], inverse[32], inverse_high[32];
    constexpr WideTables() : log1{}, log13{}, exp1{}, exp11_high{}, inverse{}, inverse_high{} {
        for (unsigned i = 0; i < 32; ++i) {
            const unsigned j = i & 15;
            log1[i] = box_tables.log1[j];
            log13[i] = box_tables.log13[j];
            exp1[i] = box_tables.exp1[j];
            exp11_high[i] = static_cast<Byte>(box_tables.exp11[j] << 4);
            inverse[i] = box_tables.inverse[j];
            inverse_high[i] = static_cast<Byte>(box_tables.inverse[j] << 4);
        }
    }
};
alignas(32) constexpr WideTables wide{};

#define MKV_INLINE inline __attribute__((always_inline))

MKV_INLINE __m256i load32(const Byte* p) {
    return _mm256_load_si256(reinterpret_cast<const __m256i*>(p));
}

// The six S-box tables and the LFSR reduction table, loaded once per batch.
// The empty asm hides their constant values from the compiler so that it
// keeps them in registers instead of re-loading each one before every use.
struct Box {
    __m256i log1, log13, exp1, exp11_high, inverse, inverse_high, reduction;
    MKV_INLINE Box()
        : log1(load32(wide.log1)), log13(load32(wide.log13)), exp1(load32(wide.exp1)),
          exp11_high(load32(wide.exp11_high)), inverse(load32(wide.inverse)),
          inverse_high(load32(wide.inverse_high)), reduction(_mm256_set1_epi8(0x2b)) {
        asm("" : "+x"(log1), "+x"(log13), "+x"(exp1), "+x"(exp11_high), "+x"(inverse),
            "+x"(inverse_high), "+x"(reduction));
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
MKV_INLINE __m256i sbox(__m256i x, __m256i mask, const Box& t) {
    const auto b = _mm256_and_si256(x, mask);
    const auto a = _mm256_and_si256(_mm256_srli_epi16(x, 4), mask);
    const auto a_log13 = _mm256_shuffle_epi8(t.log13, a);
    const auto high_log = _mm256_adds_epu8(a_log13, _mm256_shuffle_epi8(t.log1, b));
    const auto high_index = _mm256_min_epu8(high_log, _mm256_sub_epi8(high_log, mask));
    const auto low_log = _mm256_adds_epu8(high_index, a_log13);
    const auto low_index = _mm256_min_epu8(low_log, _mm256_sub_epi8(low_log, mask));
    const auto product = _mm256_or_si256(_mm256_shuffle_epi8(t.exp1, low_index),
                                         _mm256_shuffle_epi8(t.exp11_high, high_index));
    const auto inverse = _mm256_or_si256(_mm256_shuffle_epi8(t.inverse, a),
                                         _mm256_shuffle_epi8(t.inverse_high, b));
    return _mm256_blendv_epi8(product, inverse, high_log);
}

// Round keys with every byte replicated into a 32-bit word: wide[16 * r + i]
// holds byte i of round key r. VPBROADCASTD from memory is a pure load,
// unlike VPBROADCASTB, which also needs the shuffle port.
using Wide = std::uint32_t;
MKV_INLINE __m256i key_byte(const Wide* key, unsigned i) {
    return _mm256_set1_epi32(static_cast<int>(key[i]));
}

// Multiplication by x up to a constant: x * f ^ 0x2b. PSHUFB of a uniform
// 0x2b table yields 0x2b where the top bit of f is clear, so this takes three
// micro-ops instead of four. The constant is affine and passes through the
// linear word LFSR to a fixed offset, which avx2_wide_keys folds into the
// second key of each round pair.
MKV_INLINE __m256i xtime_offset(__m256i f, const Box& t) {
    return _mm256_add_epi8(f, f) ^ _mm256_shuffle_epi8(t.reduction, f);
}

struct LfsrOffset {
    Byte d[4];
    constexpr LfsrOffset() : d{} {
        unsigned s[4] = {0, 0, 0, 0};
        for (unsigned step = 0; step < 4; ++step) {
            const unsigned f = s[1] ^ s[3];
            const unsigned twice = ((f << 1) & 0xff) ^ ((f & 0x80) ? 0u : 0x2bu);
            const unsigned next = s[0] ^ s[2] ^ s[3] ^ twice;
            s[0] = s[1];
            s[1] = s[2];
            s[2] = s[3];
            s[3] = next;
        }
        for (unsigned i = 0; i < 4; ++i)
            d[i] = static_cast<Byte>(s[i]);
    }
};
constexpr LfsrOffset lfsr_offset{};

// Round pair on words First..Last-1 written phase by phase (first S-box layer
// of every word, LFSR steps interleaved across words, second layer), so the
// serial LFSR chains of different words overlap in the scheduler.
template <unsigned First, unsigned Last>
MKV_INLINE void round_pair(__m256i* state, const Wide* keys, __m256i mask, const Box& box) {
    __m256i t[16], sum[4];
    for (unsigned w = First; w < Last; ++w)
        for (unsigned i = 0; i < 4; ++i) {
            const unsigned r = (w + i) & 3;
            t[4 * w + i] = sbox(state[4 * w + r] ^ key_byte(keys, 4 * w + r), mask, box);
        }
    for (unsigned w = First; w < Last; ++w)
        sum[w] = t[4 * w] ^ t[4 * w + 2] ^ t[4 * w + 3];
    for (unsigned step = 0; step < 4; ++step)
        for (unsigned w = First; w < Last; ++w) {
            // Element j of the shift register is in slot (step + j) & 3.
            const auto b = t[4 * w + ((step + 1) & 3)];
            const auto d = t[4 * w + ((step + 3) & 3)];
            const auto feedback = b ^ d;
            const auto next = sum[w] ^ xtime_offset(feedback, box);
            sum[w] = feedback ^ next;
            t[4 * w + (step & 3)] = next;
        }
    for (unsigned w = First; w < Last; ++w)
        for (unsigned i = 0; i < 4; ++i)
            state[4 * w + i] = sbox(t[4 * w + i] ^ key_byte(keys + 16, 4 * w + i), mask, box);
}

MKV_INLINE void mix_words(__m256i* state) {
    for (unsigned i = 0; i < 4; ++i) {
        const auto sum = state[i] ^ state[4 + i] ^ state[8 + i] ^ state[12 + i];
        state[i] ^= sum;
        state[4 + i] ^= sum;
        state[8 + i] ^= sum;
        state[12 + i] ^= sum;
    }
}

// Byte planes of the 32 big-endian counters counter .. counter + 31.
MKV_INLINE void counter_planes(__m256i* planes, std::uint32_t counter) {
    const auto iota = _mm256_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                       17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31);
    if ((counter & 0xffff) <= 0xffff - 31) {
        // Only the two low bytes vary; the counter itself is public.
        const auto low = _mm256_set1_epi8(static_cast<char>(counter));
        const auto byte0 = _mm256_add_epi8(low, iota);
        // All-ones where the low byte did not wrap.
        const auto same = _mm256_cmpeq_epi8(_mm256_max_epu8(byte0, low), byte0);
        planes[0] = _mm256_set1_epi8(static_cast<char>(counter >> 24));
        planes[1] = _mm256_set1_epi8(static_cast<char>(counter >> 16));
        planes[2] = _mm256_add_epi8(_mm256_set1_epi8(static_cast<char>((counter >> 8) + 1)), same);
        planes[3] = byte0;
        return;
    }
    for (unsigned i = 0; i < 4; ++i) {
        alignas(32) Byte lanes[32];
        for (unsigned j = 0; j < 32; ++j)
            lanes[j] = static_cast<Byte>((counter + j) >> (24 - 8 * i));
        planes[i] = load32(lanes);
    }
}

void prefix_ctr32(const Wide* keys, const Tag& prefix, std::uint32_t counter, Byte* out,
                  const Byte* in) noexcept {
    const auto mask = _mm256_set1_epi8(15);
    const Box box;
    __m256i state[16];
    for (unsigned i = 0; i < 12; ++i)
        state[i] = _mm256_set1_epi8(static_cast<char>(prefix[i]));
    counter_planes(state + 12, counter);
    // Round pair 0: only word 3 depends on the counter.
    round_pair<3, 4>(state, keys, mask, box);
    mix_words(state);
    // Round pair 1: word 3 is w0 ^ w1 ^ w2 of the cached prefix again.
    round_pair<0, 2>(state, keys + 32, mask, box);
    round_pair<2, 3>(state, keys + 32, mask, box);
    for (unsigned i = 12; i < 16; ++i)
        state[i] = _mm256_set1_epi8(static_cast<char>(prefix[i]));
    mix_words(state);
#pragma GCC unroll 1
    for (unsigned round = 4; round < 18; round += 2) {
        const auto* round_keys = keys + 16 * round;
        // Two words at a time: their LFSR chains overlap, while the
        // scheduler still sees the next pair's independent work.
        round_pair<0, 2>(state, round_keys, mask, box);
        round_pair<2, 4>(state, round_keys, mask, box);
        mix_words(state);
    }
    for (unsigned i = 0; i < 16; ++i)
        state[i] ^= key_byte(keys + 16 * 18, i);
    __m256i scratch[16];
    transpose_step<Avx2, 1>(scratch, state);
    transpose_step<Avx2, 2>(state, scratch);
    transpose_step<Avx2, 4>(scratch, state);
    transpose_step<Avx2, 8>(state, scratch);
    if (in) {
        for (unsigned i = 0; i < 16; ++i)
            Avx2::xor_row(out + 16 * i, in + 16 * i, state[i]);
    } else {
        for (unsigned i = 0; i < 16; ++i)
            Avx2::store_row(out + 16 * i, state[i]);
    }
}
} // namespace

void avx2_ctr32(const Tag* keys, const Nonce& nonce, const Tag& prefix, std::uint32_t counter,
                Byte* out, const Byte* in) noexcept {
    ctr_planes<Avx, false>(keys, nonce, prefix, counter, out, in);
}

void avx2_wide_keys(const Tag* keys, std::uint32_t* wide) noexcept {
    for (unsigned r = 0; r < 19; ++r) {
        auto key = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys[r].data()));
        // Second key of each round pair absorbs the LFSR offset of xtime_offset.
        if (r & 1)
            key = _mm_xor_si128(key, _mm_set1_epi32(static_cast<int>(
                                         lfsr_offset.d[0] | lfsr_offset.d[1] << 8 |
                                         lfsr_offset.d[2] << 16 |
                                         static_cast<unsigned>(lfsr_offset.d[3]) << 24)));
        for (unsigned q = 0; q < 4; ++q) {
            const auto index = _mm_add_epi8(
                _mm_setr_epi8(0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3),
                _mm_set1_epi8(static_cast<char>(4 * q)));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(wide + 16 * r + 4 * q),
                             _mm_shuffle_epi8(key, index));
        }
    }
}

void avx2_wide_ctr32(const std::uint32_t* wide, const Tag& prefix, std::uint32_t counter,
                     Byte* out, const Byte* in) noexcept {
    prefix_ctr32(wide, prefix, counter, out, in);
}

void avx2_prefix_ctr32(const Tag* keys, const Nonce&, const Tag& prefix, std::uint32_t counter,
                       Byte* out, const Byte* in) noexcept {
    alignas(32) std::uint32_t wide[16 * 19];
    avx2_wide_keys(keys, wide);
    prefix_ctr32(wide, prefix, counter, out, in);
    // Do not leave the replicated round keys on the stack.
    std::memset(wide, 0, sizeof(wide));
    asm volatile("" : : "r"(wide) : "memory");
}

// Exhaustive check of the AVX2 S-box against the reference definition.
bool avx2_sbox_selftest() noexcept {
    const auto mask = _mm256_set1_epi8(15);
    const Box tables;
    for (unsigned base = 0; base < 256; base += 32) {
        alignas(32) Byte in[32], out[32];
        for (unsigned i = 0; i < 32; ++i)
            in[i] = static_cast<Byte>(base + i);
        _mm256_store_si256(reinterpret_cast<__m256i*>(out), sbox(load32(in), mask, tables));
        for (unsigned i = 0; i < 32; ++i)
            if (out[i] != static_cast<Byte>(box(in[i]) ^ 1))
                return false;
    }
    return true;
}
} // namespace mkv::detail
