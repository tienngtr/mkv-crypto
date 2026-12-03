// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_PREFIX_PLANES_HPP_q7RcWm
#define INCLUDED_ARCH_PREFIX_PLANES_HPP_q7RcWm
// The cached-prefix CTR kernel shared by the SIMD backends of every
// architecture, byte-sliced and with counter-mode caching:
// - Byte-slicing: a batch of Ops::width blocks is held as 16 vectors, where
//   vector i holds byte i of every block, so one instruction applies a step
//   to the same byte of all blocks, and MixWords's word rotations become a
//   renaming of vectors.
// - Counter-mode caching, after Bernstein and Schwabe's
//   "New AES software speed records" (2008): with
//   a 96-bit nonce, the counter is word 3 of the input block. Words 0..2 of
//   the first round and, since XWords gives word 3 the XOR of words 0..2,
//   word 3 of the second round up to XWords depend only on the nonce. The
//   engine computes them once per nonce as the prefix (prepare_prefix).
// Everything is inlined into one function per backend: word
// indices are compile-time constants, and an Ops object (see PlaneOps)
// holds the tables and constants that its S-box keeps in registers for the
// whole batch.
#include "common/compiler.hpp"
#include "engine/engine.hpp"
#include "mkv128/mkv128.hpp"

#include <concepts>

namespace mkv::detail {

// The operations a SIMD backend provides to the kernel, on vectors of width
// lanes of one byte each.
template <class Ops>
concept PlaneOps = requires(const Ops& ops, typename Ops::Vector v, const Block& block,
                            const WideKey* key, WideKey* wide, Byte* out, const Byte* in) {
    { Ops::width } -> std::convertible_to<unsigned>;
    // Whether xtime returns x * f ^ 0x2b instead of x * f.
    { Ops::xtime_offset } -> std::convertible_to<bool>;
    // A byte in every lane, and the broadcast of one wide key word.
    { Ops::byte(0) } -> std::same_as<typename Ops::Vector>;
    { Ops::key(key) } -> std::same_as<typename Ops::Vector>;
    // The 16 words of key ^ offset with each byte replicated.
    Ops::spread_key(block, block, wide);
    { Ops::add(v, v) } -> std::same_as<typename Ops::Vector>;
    { v ^ v } -> std::convertible_to<typename Ops::Vector>;
    { Ops::load_lanes(in) } -> std::same_as<typename Ops::Vector>;
    // high + 1 in lanes where byte0 wrapped around below low, high elsewhere.
    { Ops::carry_plane(v, v, 0u) } -> std::same_as<typename Ops::Vector>;
    // The low or high halves of two vectors interleaved in units of 1, 2,
    // 4 or 8 bytes.
    { Ops::template unpack<1, false>(v, v) } -> std::same_as<typename Ops::Vector>;
    // One output row of 16 bytes per 128-bit part; load_row is the inverse
    // of store_row.
    Ops::store_row(out, v);
    Ops::xor_row(out, in, v);
    { Ops::load_row(in) } -> std::same_as<typename Ops::Vector>;
    // The S-box without its 0x01 output offset, and the LFSR step.
    { ops.substitute(v) } -> std::same_as<typename Ops::Vector>;
    { ops.xtime(v) } -> std::same_as<typename Ops::Vector>;
    // Optional: group, the number of words that round_on_words interleaves (1,
    // 2 or 4; default 4), and xor3 with xtime_xor (see HasXor3).
};

// LFSR state offset left by xtime(f) = x * f ^ 0x2b after the four steps of
// one word; the second key of each round absorbs it.
struct LfsrOffset {
    Byte d[4];

    constexpr LfsrOffset() : d{} {
        unsigned s[4] = {0, 0, 0, 0};
        for (unsigned step = 0; step < 4; ++step) {
            const unsigned f = s[1] ^ s[3];
            const unsigned doubled = ((f << 1) & 0xff) ^ ((f & 0x80) ? 0u : 0x2bu);
            const unsigned next = s[0] ^ s[2] ^ s[3] ^ doubled;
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

// The offset as a key, for the bytes of all four words.
inline constexpr Block lfsr_offset_key = [] {
    Block key{};
    for (unsigned i = 0; i < 16; ++i)
        key[i] = lfsr_offset.d[i & 3];
    return key;
}();

// Fills wide with the replicated round keys, folding in the LFSR offset if
// the backend's xtime leaves one.
template <PlaneOps Ops, unsigned Rounds = round_keys>
MKV_INLINE void make_wide_keys(const Block* keys, WideKey* wide) noexcept {
    constexpr Block zero{};
    MKV_UNROLL
    for (unsigned r = 0; r < Rounds; ++r)
        Ops::spread_key(keys[r], Ops::xtime_offset && (r & 1) ? lfsr_offset_key : zero,
                        wide + 16 * r);
}

// Whether Ops has xor3 (a three-way XOR in one instruction) and xtime_xor
// (s ^ xtime(f)). With them, XWords also adds the next round key, so that
// every output is one xor3 of three inputs. The others use plain XORs:
// wrapping those in helpers changed GCC's x86 code and cost 2% there.
template <class Ops>
concept HasXor3 = requires(const Ops& ops, typename Ops::Vector v) {
    Ops::xor3(v, v, v);
    ops.xtime_xor(v, v);
};

// A round up to XWords (AddRoundKey, SubCells, MixWords, AddRoundKey,
// SubCells), which works on each word separately, on words First..Last-1.
// The state is in byte planes: state[4 w + j] holds byte j of word w of
// every block. MixWords's word rotation is a renaming of those planes, and
// its matrix four LFSR steps (see mkv128.hpp). The words are written phase
// by phase (first S-box layer of every word, LFSR steps interleaved across
// words, second layer), so the
// serial LFSR chains of different words overlap in the scheduler. All four
// words at once measured 10% faster than two at a time for AVX2 on Zen 3,
// and llvm-mca predicts 12% for GFNI and AVX-512 VBMI on Granite Rapids.
// With Keyed, the state already includes the first round key.
template <class Ops, unsigned First, unsigned Last, bool Keyed = false>
MKV_INLINE void round_on_words(const Ops& ops, typename Ops::Vector* state, const WideKey* keys) {
    typename Ops::Vector t[16], sum[4];
    MKV_UNROLL
    for (unsigned w = First; w < Last; ++w) {
        MKV_UNROLL
        for (unsigned i = 0; i < 4; ++i) {
            const unsigned r = (w + i) & 3;
            if constexpr (Keyed)
                t[4 * w + i] = ops.substitute(state[4 * w + r]);
            else
                t[4 * w + i] = ops.substitute(state[4 * w + r] ^ Ops::key(keys + 4 * w + r));
        }
    }
    // The LFSR keeps a ^ c ^ d in sum: with feedback b ^ d, the next element
    // is sum ^ xtime(feedback) and the next sum is feedback ^ next.
    MKV_UNROLL
    for (unsigned w = First; w < Last; ++w)
        if constexpr (HasXor3<Ops>)
            sum[w] = Ops::xor3(t[4 * w], t[4 * w + 2], t[4 * w + 3]);
        else
            sum[w] = t[4 * w] ^ t[4 * w + 2] ^ t[4 * w + 3];
    MKV_UNROLL
    for (unsigned step = 0; step < 4; ++step) {
        MKV_UNROLL
        for (unsigned w = First; w < Last; ++w) {
            // Element j of the shift register is in slot (step + j) & 3.
            const auto b = t[4 * w + ((step + 1) & 3)];
            const auto d = t[4 * w + ((step + 3) & 3)];
            const auto feedback = b ^ d;
            typename Ops::Vector next;
            if constexpr (HasXor3<Ops>)
                next = ops.xtime_xor(feedback, sum[w]);
            else
                next = sum[w] ^ ops.xtime(feedback);
            sum[w] = feedback ^ next;
            t[4 * w + (step & 3)] = next;
        }
    }
    MKV_UNROLL
    for (unsigned w = First; w < Last; ++w) {
        MKV_UNROLL
        for (unsigned i = 0; i < 4; ++i)
            state[4 * w + i] = ops.substitute(t[4 * w + i] ^ Ops::key(keys + 16 + 4 * w + i));
    }
}

// Words per round_on_words call: Ops::group if given, else all four.
template <class Ops> consteval unsigned words_per_group() {
    if constexpr (requires { Ops::group; })
        return Ops::group;
    else
        return 4;
}

// round_on_words on all four words, in groups of words_per_group words.
template <class Ops, bool Keyed = false, unsigned First = 0>
MKV_INLINE void round_on_all_words(const Ops& ops, typename Ops::Vector* state,
                                   const WideKey* keys) {
    if constexpr (First < 4) {
        constexpr unsigned last = First + words_per_group<Ops>();
        round_on_words<Ops, First, last, Keyed>(ops, state, keys);
        round_on_all_words<Ops, Keyed, last>(ops, state, keys);
    }
}

// XWords: each word becomes the XOR of the other three, that is, the XOR of
// all four added to it.
template <class Ops> MKV_INLINE void xwords(typename Ops::Vector* state) {
    MKV_UNROLL
    for (unsigned i = 0; i < 4; ++i) {
        const auto sum = state[i] ^ state[4 + i] ^ state[8 + i] ^ state[12 + i];
        state[i] ^= sum;
        state[4 + i] ^= sum;
        state[8 + i] ^= sum;
        state[12 + i] ^= sum;
    }
}

// XWords followed by the addition of the 16 words of key: each output is
// the XOR of the other three words of its column and its key word.
template <class Ops>
MKV_INLINE void xwords_keyed(typename Ops::Vector* state, const WideKey* keys) {
    MKV_UNROLL
    for (unsigned i = 0; i < 4; ++i) {
        const auto a = state[i], b = state[4 + i], c = state[8 + i], d = state[12 + i];
        const auto ab = a ^ b, cd = c ^ d;
        state[i] = Ops::xor3(cd, b, Ops::key(keys + i));
        state[4 + i] = Ops::xor3(cd, a, Ops::key(keys + 4 + i));
        state[8 + i] = Ops::xor3(ab, d, Ops::key(keys + 8 + i));
        state[12 + i] = Ops::xor3(ab, c, Ops::key(keys + 12 + i));
    }
}

// One step of the byte-plane transpose: interleaves Group-byte units of
// rows row + i and row + Group + i.
template <class Ops, unsigned Group>
MKV_INLINE void transpose_step(typename Ops::Vector (&out)[16],
                               const typename Ops::Vector (&in)[16]) {
    MKV_UNROLL
    for (unsigned row = 0; row < 16; row += 2 * Group) {
        MKV_UNROLL
        for (unsigned i = 0; i < Group; ++i) {
            auto a = in[row + i], b = in[row + Group + i];
            out[row + 2 * i] = Ops::template unpack<Group, false>(a, b);
            out[row + 2 * i + 1] = Ops::template unpack<Group, true>(a, b);
        }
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

// The rounds of a cached-prefix batch. state holds the prefix planes of
// words 0..2 and the counter planes. The first round only needs word 3,
// which depends on the counter, and the second recomputes words 0..2 after
// XWords, restoring word 3 from prefix(12..15); see prepare_prefix. On
// return, state holds the keystream rows.
template <class Ops, class Prefix>
MKV_INLINE void prefix_rounds(const Ops& ops, const WideKey* keys,
                              typename Ops::Vector (&state)[16], Prefix prefix) {
    if constexpr (HasXor3<Ops>) {
        // The same rounds with each XWords adding the next round key, and
        // the last one the final key.
        round_on_words<Ops, 3, 4>(ops, state, keys);
        xwords_keyed<Ops>(state, keys + 32);
        round_on_words<Ops, 0, 3, true>(ops, state, keys + 32);
        MKV_UNROLL
        for (unsigned i = 12; i < 16; ++i)
            state[i] = prefix(i);
        xwords_keyed<Ops>(state, keys + 64);
        MKV_NO_LOOP_UNROLL
        for (unsigned round = 4; round < 18; round += 2) {
            round_on_all_words<Ops, true>(ops, state, keys + 16 * round);
            xwords_keyed<Ops>(state, keys + 16 * (round + 2));
        }
    } else {
        round_on_words<Ops, 3, 4>(ops, state, keys);
        xwords<Ops>(state);
        round_on_words<Ops, 0, 3>(ops, state, keys + 32);
        MKV_UNROLL
        for (unsigned i = 12; i < 16; ++i)
            state[i] = prefix(i);
        xwords<Ops>(state);
        MKV_NO_LOOP_UNROLL
        for (unsigned round = 4; round < 18; round += 2) {
            round_on_all_words<Ops>(ops, state, keys + 16 * round);
            xwords<Ops>(state);
        }
        MKV_UNROLL
        for (unsigned i = 0; i < 16; ++i)
            state[i] ^= Ops::key(keys + 16 * 18 + i);
    }
    typename Ops::Vector scratch[16];
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
}

// Ops::width counter blocks of one nonce from its cached prefix.
template <PlaneOps Ops>
MKV_INLINE void prefix_ctr(const Ops& ops, const WideKey* keys, const Block& prefix,
                           std::uint32_t counter, Byte* out, const Byte* in) {
    typename Ops::Vector state[16];
    MKV_UNROLL
    for (unsigned i = 0; i < 12; ++i)
        state[i] = Ops::byte(prefix[i]);
    counter_planes<Ops>(state + 12, counter);
    prefix_rounds(ops, keys, state, [&](unsigned i) { return Ops::byte(prefix[i]); });
    if (in) {
        MKV_UNROLL
        for (unsigned i = 0; i < 16; ++i)
            Ops::xor_row(out + 16 * i, in + 16 * i, state[i]);
    } else {
        MKV_UNROLL
        for (unsigned i = 0; i < 16; ++i)
            Ops::store_row(out + 16 * i, state[i]);
    }
}

// Ops::width keystream blocks with a nonce per lane, for batches of short
// packets: block i is the counter block with counters[i] of the nonce whose
// cached prefix is prefixes[i]. The transpose that turns planes into rows is
// its own inverse, so it also turns the prefixes into planes. The counters
// are bytes (see LanesFunction), which form the low plane of word 3
// directly: building four planes from 32-bit counters with byte stores
// took 190 of the AVX2 batch's 2,380 cycles on Zen 3+.
template <PlaneOps Ops>
MKV_INLINE void lanes_ctr(const Ops& ops, const WideKey* keys, const Block* prefixes,
                          const Byte* counters, Byte* out) {
    typename Ops::Vector planes[16], scratch[16], state[16];
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        planes[i] = Ops::load_row(prefixes[i].data());
    transpose_step<Ops, 1>(scratch, planes);
    transpose_step<Ops, 2>(planes, scratch);
    transpose_step<Ops, 4>(scratch, planes);
    transpose_step<Ops, 8>(planes, scratch);
    MKV_UNROLL
    for (unsigned i = 0; i < 12; ++i)
        state[i] = planes[i];
    state[12] = state[13] = state[14] = Ops::byte(0);
    state[15] = Ops::load_lanes(counters);
    prefix_rounds(ops, keys, state, [&](unsigned i) { return planes[i]; });
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        Ops::store_row(out + 16 * i, state[i]);
}

// The cached prefixes (see prepare_prefix) of Ops::width nonces at once:
// in holds their counter blocks with counter 0 as rows, and out, which may
// be in, receives the prefixes. In byte planes, the first round runs
// on words 0..2 only, and word 3 of the second, whose input after XWords
// is the XOR of words 0..2, so neither depends on the counter. keys holds
// the wide keys of the first four round keys.
template <PlaneOps Ops>
MKV_INLINE void prefixes_in_planes(const Ops& ops, const WideKey* keys, const Byte* in, Byte* out) {
    typename Ops::Vector state[16], scratch[16];
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        state[i] = Ops::load_row(in + 16 * i);
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    round_on_words<Ops, 0, 3>(ops, state, keys);
    MKV_UNROLL
    for (unsigned i = 0; i < 4; ++i)
        state[12 + i] = state[i] ^ state[4 + i] ^ state[8 + i];
    round_on_words<Ops, 3, 4>(ops, state, keys + 32);
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        Ops::store_row(out + 16 * i, state[i]);
}

// Prefixes of the first nonces in batches of Ops::width while at least
// MinPlanes remain, padding the last batch. Returns how many it computed;
// the caller computes the rest another way.
template <PlaneOps Ops, std::size_t MinPlanes>
MKV_INLINE std::size_t prefixes_in_batches(const Block* keys, const Iv96* nonces, Block* prefixes,
                                           std::size_t count) {
    if (count < MinPlanes)
        return 0;
    alignas(64) WideKey wide[16 * 4];
    make_wide_keys<Ops, 4>(keys, wide);
    alignas(64) Block rows[Ops::width];
    const Ops ops;
    std::size_t done = 0;
    while (count - done >= MinPlanes) {
        const auto n = count - done < Ops::width ? count - done : std::size_t{Ops::width};
        for (std::size_t j = 0; j < Ops::width; ++j)
            rows[j] = counter_block(nonces[done + (j < n ? j : n - 1)], 0);
        prefixes_in_planes(ops, wide, rows[0].data(), rows[0].data());
        for (std::size_t j = 0; j < n; ++j)
            prefixes[done + j] = rows[j];
        done += n;
    }
    secure_zero(wide, sizeof(wide));
    secure_zero(rows, sizeof(rows));
    return done;
}

// The engine entry points: from expanded round keys (replicated per call
// and wiped afterwards), or from wide keys prepared once per packet.
template <PlaneOps Ops>
MKV_INLINE void prefix_ctr_from_keys(const Block* keys, const Block& prefix, std::uint32_t counter,
                                     Byte* out, const Byte* in) {
    alignas(64) WideKey wide[wide_key_words];
    make_wide_keys<Ops>(keys, wide);
    prefix_ctr(Ops(), wide, prefix, counter, out, in);
    // Do not leave the replicated round keys on the stack.
    secure_zero(wide, sizeof(wide));
}

} // namespace mkv::detail

#endif // INCLUDED_ARCH_PREFIX_PLANES_HPP_q7RcWm
