// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_X86_PREFIX_PLANES_HPP_q7RcWm
#define INCLUDED_ARCH_X86_PREFIX_PLANES_HPP_q7RcWm
// The cached-prefix CTR kernel shared by the AVX2, GFNI and AVX-512 VBMI
// backends. Everything is inlined into one function per backend: word
// indices are compile-time constants, and an Ops object holds the tables
// and constants that its S-box keeps in registers for the whole batch.
//
// Ops provides:
// - Vector, width (lanes) and xtime_offset (whether xtime returns
//   x * f ^ 0x2b instead of x * f);
// - static byte, key (broadcast of one wide key word), add (bytewise),
//   load_lanes, carry_plane, unpack, store_row and xor_row;
// - member substitute (the S-box without its 0x01 output offset) and xtime.
#include "arch/x86/byte_planes.hpp"
#include "common/compiler.hpp"

#include <tmmintrin.h>

namespace mkv::detail {

// Round keys with every byte replicated into a 32-bit word: wide[16 * r + i]
// holds byte i of round key r. A 32-bit broadcast from memory is a pure
// load, unlike a byte broadcast, which also needs the shuffle port.
using WideKey = std::uint32_t;
inline constexpr unsigned wide_key_words = 16 * round_keys;

// LFSR state offset left by xtime(f) = x * f ^ 0x2b after the four steps of
// one word; the second key of each round pair absorbs it.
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
inline constexpr LfsrOffset lfsr_offset{};

// Fills wide with the replicated round keys, folding in the LFSR offset if
// the backend's xtime leaves one.
MKV_INLINE void make_wide_keys(const Block* keys, WideKey* wide, bool xtime_offset) noexcept {
    const auto offset = _mm_set1_epi32(
        xtime_offset
            ? static_cast<int>(lfsr_offset.d[0] | lfsr_offset.d[1] << 8 | lfsr_offset.d[2] << 16 |
                               static_cast<unsigned>(lfsr_offset.d[3]) << 24)
            : 0);
    for (unsigned r = 0; r < round_keys; ++r) {
        auto key = _mm_loadu_si128(reinterpret_cast<const __m128i*>(keys[r].data()));
        if (r & 1)
            key = _mm_xor_si128(key, offset);
        for (unsigned q = 0; q < 4; ++q) {
            const auto index =
                _mm_add_epi8(_mm_setr_epi8(0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3),
                             _mm_set1_epi8(static_cast<char>(4 * q)));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(wide + 16 * r + 4 * q),
                             _mm_shuffle_epi8(key, index));
        }
    }
}

// Round pair on words First..Last-1 written phase by phase (first S-box layer
// of every word, LFSR steps interleaved across words, second layer), so the
// serial LFSR chains of different words overlap in the scheduler. All four
// words at once measured 10% faster than two at a time for AVX2 on Zen 3,
// and llvm-mca predicts 12% for GFNI and AVX-512 VBMI on Granite Rapids.
template <class Ops, unsigned First, unsigned Last>
MKV_INLINE void round_pair(const Ops& ops, typename Ops::Vector* state, const WideKey* keys) {
    typename Ops::Vector t[16], sum[4];
    for (unsigned w = First; w < Last; ++w)
        for (unsigned i = 0; i < 4; ++i) {
            const unsigned r = (w + i) & 3;
            t[4 * w + i] = ops.substitute(state[4 * w + r] ^ Ops::key(keys + 4 * w + r));
        }
    // The LFSR keeps a ^ c ^ d in sum: with feedback b ^ d, the next element
    // is sum ^ xtime(feedback) and the next sum is feedback ^ next.
    for (unsigned w = First; w < Last; ++w)
        sum[w] = t[4 * w] ^ t[4 * w + 2] ^ t[4 * w + 3];
    for (unsigned step = 0; step < 4; ++step)
        for (unsigned w = First; w < Last; ++w) {
            // Element j of the shift register is in slot (step + j) & 3.
            const auto b = t[4 * w + ((step + 1) & 3)];
            const auto d = t[4 * w + ((step + 3) & 3)];
            const auto feedback = b ^ d;
            const auto next = sum[w] ^ ops.xtime(feedback);
            sum[w] = feedback ^ next;
            t[4 * w + (step & 3)] = next;
        }
    for (unsigned w = First; w < Last; ++w)
        for (unsigned i = 0; i < 4; ++i)
            state[4 * w + i] = ops.substitute(t[4 * w + i] ^ Ops::key(keys + 16 + 4 * w + i));
}

template <class Ops> MKV_INLINE void mix_words(typename Ops::Vector* state) {
    for (unsigned i = 0; i < 4; ++i) {
        const auto sum = state[i] ^ state[4 + i] ^ state[8 + i] ^ state[12 + i];
        state[i] ^= sum;
        state[4 + i] ^= sum;
        state[8 + i] ^= sum;
        state[12 + i] ^= sum;
    }
}

inline constexpr struct Iota {
    alignas(64) Byte bytes[64];
    constexpr Iota() : bytes{} {
        for (unsigned i = 0; i < 64; ++i)
            bytes[i] = static_cast<Byte>(i);
    }
} iota{};

// Byte planes of the big-endian counters counter .. counter + width - 1.
template <class Ops>
MKV_INLINE void counter_planes(typename Ops::Vector* planes, std::uint32_t counter) {
    if ((counter & 0xffff) <= 0xffff - (Ops::width - 1)) {
        // Only the two low bytes vary; the counter itself is public.
        const auto low = Ops::byte(static_cast<int>(counter & 0xff));
        const auto byte0 = Ops::add(low, Ops::load_lanes(iota.bytes));
        planes[0] = Ops::byte(static_cast<int>(counter >> 24));
        planes[1] = Ops::byte(static_cast<int>((counter >> 16) & 0xff));
        planes[2] = Ops::carry_plane(byte0, low, (counter >> 8) & 0xff);
        planes[3] = byte0;
        return;
    }
    for (unsigned i = 0; i < 4; ++i) {
        alignas(64) Byte lanes[Ops::width];
        for (unsigned j = 0; j < Ops::width; ++j)
            lanes[j] = static_cast<Byte>((counter + j) >> (24 - 8 * i));
        planes[i] = Ops::load_lanes(lanes);
    }
}

// Ops::width counter blocks from the cached prefix. The first round pair
// only needs word 3, which depends on the counter, and the second recomputes
// words 0..2 after MixWords; see prepare_prefix.
template <class Ops>
MKV_INLINE void prefix_ctr(const Ops& ops, const WideKey* keys, const Block& prefix,
                           std::uint32_t counter, Byte* out, const Byte* in) {
    typename Ops::Vector state[16];
    for (unsigned i = 0; i < 12; ++i)
        state[i] = Ops::byte(prefix[i]);
    counter_planes<Ops>(state + 12, counter);
    round_pair<Ops, 3, 4>(ops, state, keys);
    mix_words<Ops>(state);
    round_pair<Ops, 0, 3>(ops, state, keys + 32);
    for (unsigned i = 12; i < 16; ++i)
        state[i] = Ops::byte(prefix[i]);
    mix_words<Ops>(state);
#pragma GCC unroll 1
    for (unsigned round = 4; round < 18; round += 2) {
        round_pair<Ops, 0, 4>(ops, state, keys + 16 * round);
        mix_words<Ops>(state);
    }
    for (unsigned i = 0; i < 16; ++i)
        state[i] ^= Ops::key(keys + 16 * 18 + i);
    typename Ops::Vector scratch[16];
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    if (in) {
        for (unsigned i = 0; i < 16; ++i)
            Ops::xor_row(out + 16 * i, in + 16 * i, state[i]);
    } else {
        for (unsigned i = 0; i < 16; ++i)
            Ops::store_row(out + 16 * i, state[i]);
    }
}

// The engine entry points: from expanded round keys (replicated per call
// and wiped afterwards), or from wide keys prepared once per packet.
template <class Ops>
MKV_INLINE void prefix_ctr_from_keys(const Block* keys, const Block& prefix, std::uint32_t counter,
                                     Byte* out, const Byte* in) {
    alignas(64) WideKey wide[wide_key_words];
    make_wide_keys(keys, wide, Ops::xtime_offset);
    prefix_ctr(Ops(), wide, prefix, counter, out, in);
    // Do not leave the replicated round keys on the stack.
    secure_zero(wide, sizeof(wide));
}
} // namespace mkv::detail

#endif // INCLUDED_ARCH_X86_PREFIX_PLANES_HPP_q7RcWm
