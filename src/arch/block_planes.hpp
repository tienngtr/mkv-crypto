// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_BLOCK_PLANES_HPP_h3Vn8D
#define INCLUDED_ARCH_BLOCK_PLANES_HPP_h3Vn8D
// Batches of independent blocks for the modes that encrypt arbitrary
// blocks, such as ECB and XTS, shared by the SIMD backends like the CTR
// kernel in prefix_planes.hpp. A batch transposes Ops::width blocks into
// byte planes (byte-slicing), runs every round on them and transposes them
// back; unlike
// CTR, no part of the first round is shared between the blocks. The
// inverse batches decrypt the same way with Ops::inverse_substitute.
#include "arch/prefix_planes.hpp"

#include <cstring>

namespace mkv::detail {

// All nine rounds and the final key on byte planes.
template <class Ops>
MKV_INLINE void full_rounds(const Ops& ops, const WideKey* keys,
                            typename Ops::Vector (&state)[16]) {
    if constexpr (HasXor3<Ops>) {
        // Each XWords adds the next round key, and the last one the final
        // key, as in prefix_rounds.
        round_on_all_words<Ops>(ops, state, keys);
        xwords_keyed<Ops>(state, keys + 32);
        MKV_NO_LOOP_UNROLL
        for (unsigned round = 2; round < 18; round += 2) {
            round_on_all_words<Ops, true>(ops, state, keys + 16 * round);
            xwords_keyed<Ops>(state, keys + 16 * (round + 2));
        }
    } else {
        MKV_NO_LOOP_UNROLL
        for (unsigned round = 0; round < 18; round += 2) {
            round_on_all_words<Ops>(ops, state, keys + 16 * round);
            xwords<Ops>(state);
        }
        MKV_UNROLL
        for (unsigned i = 0; i < 16; ++i)
            state[i] ^= Ops::key(keys + 16 * 18 + i);
    }
}

// The rows of Ops::width blocks, XORed with their tweaks if tweaks is not
// null, and the reverse.
template <PlaneOps Ops>
MKV_INLINE void load_rows(typename Ops::Vector (&state)[16], const Byte* in, const Byte* tweaks) {
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        state[i] = Ops::load_row(in + 16 * i);
    if (tweaks) {
        MKV_UNROLL
        for (unsigned i = 0; i < 16; ++i)
            state[i] ^= Ops::load_row(tweaks + 16 * i);
    }
}

template <PlaneOps Ops>
MKV_INLINE void store_rows(Byte* out, const typename Ops::Vector (&state)[16], const Byte* tweaks) {
    if (tweaks) {
        MKV_UNROLL
        for (unsigned i = 0; i < 16; ++i)
            Ops::xor_row(out + 16 * i, tweaks + 16 * i, state[i]);
    } else {
        MKV_UNROLL
        for (unsigned i = 0; i < 16; ++i)
            Ops::store_row(out + 16 * i, state[i]);
    }
}

// Encrypts Ops::width blocks from in to out, which may be in itself, with
// the tweak rows of XTS if tweaks is not null. Row i
// of the transposed state is byte i of the blocks that Ops::load_row puts in
// its lanes; the transpose is its own inverse, so store_row writes each
// block back where it came from.
template <PlaneOps Ops>
MKV_INLINE void block_batch(const Ops& ops, const WideKey* keys, const Byte* in, Byte* out,
                            const Byte* tweaks) {
    typename Ops::Vector state[16], scratch[16];
    load_rows<Ops>(state, in, tweaks);
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    full_rounds(ops, keys, state);
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    store_rows<Ops>(out, state, tweaks);
}

// The inverse of a round with the same wide keys, mirroring the SIMD
// forward steps one by one, including the folded S-box constant and any
// LFSR offset of Ops::xtime: XWords undoes itself, each LFSR step runs
// backwards (from s1, s2, s3 and next, the dropped s0 is
// next ^ s2 ^ s3 ^ xtime(s1 ^ s3)), and the word rotations reverse. Like
// round_on_words, it runs on words First..Last-1 phase by phase. Without Keyed,
// it leaves out the first round key, which the next XWords adds.
template <class Ops, unsigned First, unsigned Last, bool Keyed = true>
MKV_INLINE void inverse_round_on_words(const Ops& ops, typename Ops::Vector* state,
                                       const WideKey* keys) {
    typename Ops::Vector t[16];
    MKV_UNROLL
    for (unsigned i = 4 * First; i < 4 * Last; ++i)
        t[i] = ops.inverse_substitute(state[i]) ^ Ops::key(keys + 16 + i);
    // One word's four steps at a time: interleaving the steps of four words,
    // as round_on_words does, spilled registers and cost 10% on Zen 3+.
    MKV_UNROLL
    for (unsigned w = First; w < Last; ++w) {
        auto s0 = t[4 * w], s1 = t[4 * w + 1], s2 = t[4 * w + 2], s3 = t[4 * w + 3];
        MKV_UNROLL
        for (unsigned step = 0; step < 4; ++step) {
            // With xor3, the sum is one instruction and xtime_xor adds it.
            typename Ops::Vector dropped;
            if constexpr (HasXor3<Ops>)
                dropped = ops.xtime_xor(s0 ^ s2, Ops::xor3(s3, s1, s2));
            else
                dropped = s3 ^ s1 ^ s2 ^ ops.xtime(s0 ^ s2);
            s3 = s2;
            s2 = s1;
            s1 = s0;
            s0 = dropped;
        }
        t[4 * w] = s0;
        t[4 * w + 1] = s1;
        t[4 * w + 2] = s2;
        t[4 * w + 3] = s3;
    }
    MKV_UNROLL
    for (unsigned w = First; w < Last; ++w) {
        MKV_UNROLL
        for (unsigned i = 0; i < 4; ++i) {
            const unsigned r = 4 * w + ((w + i) & 3);
            if constexpr (Keyed)
                state[r] = ops.inverse_substitute(t[4 * w + i]) ^ Ops::key(keys + r);
            else
                state[r] = ops.inverse_substitute(t[4 * w + i]);
        }
    }
}

// Words per inverse_round_on_words call: Ops::inverse_group if given, else all
// four.
template <class Ops> consteval unsigned words_per_inverse_group() {
    if constexpr (requires { Ops::inverse_group; })
        return Ops::inverse_group;
    else
        return 4;
}

template <class Ops, bool Keyed = true, unsigned First = 0>
MKV_INLINE void inverse_round_on_all_words(const Ops& ops, typename Ops::Vector* state,
                                           const WideKey* keys) {
    if constexpr (First < 4) {
        constexpr unsigned last = First + words_per_inverse_group<Ops>();
        inverse_round_on_words<Ops, First, last, Keyed>(ops, state, keys);
        inverse_round_on_all_words<Ops, Keyed, last>(ops, state, keys);
    }
}

// For the inverse batches of backends with xor3: replaces the final key and
// the first key of every round but the first by their XWords, the
// same operation on the replicated key words as on the byte planes. XWords
// is linear, so a key added before it is its XWords added after it, and
// xwords_keyed then adds it as in the forward batches, as AES's
// equivalent inverse cipher moves keys across InvMixColumns.
inline void equivalent_inverse_keys(WideKey* wide) noexcept {
    for (unsigned round = 2; round < round_keys; round += 2) {
        WideKey* key = wide + 16 * round;
        for (unsigned i = 0; i < 4; ++i) {
            const WideKey sum = key[i] ^ key[4 + i] ^ key[8 + i] ^ key[12 + i];
            key[i] ^= sum;
            key[4 + i] ^= sum;
            key[8 + i] ^= sum;
            key[12 + i] ^= sum;
        }
    }
}

// Decrypts Ops::width blocks from in to out, which may be in itself. With
// xor3, keys must have gone through equivalent_inverse_keys.
template <PlaneOps Ops>
MKV_INLINE void inverse_block_batch(const Ops& ops, const WideKey* keys, const Byte* in, Byte* out,
                                    const Byte* tweaks) {
    typename Ops::Vector state[16], scratch[16];
    load_rows<Ops>(state, in, tweaks);
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    if constexpr (HasXor3<Ops>) {
        // Each XWords adds the key before it, as moved by
        // equivalent_inverse_keys; the last round adds its own.
        xwords_keyed<Ops>(state, keys + 16 * 18);
        MKV_NO_LOOP_UNROLL
        for (unsigned round = 18; round > 2; round -= 2) {
            inverse_round_on_all_words<Ops, false>(ops, state, keys + 16 * (round - 2));
            xwords_keyed<Ops>(state, keys + 16 * (round - 2));
        }
        inverse_round_on_all_words(ops, state, keys);
    } else {
        MKV_UNROLL
        for (unsigned i = 0; i < 16; ++i)
            state[i] ^= Ops::key(keys + 16 * 18 + i);
        MKV_NO_LOOP_UNROLL
        for (unsigned round = 18; round > 0; round -= 2) {
            xwords<Ops>(state);
            inverse_round_on_all_words(ops, state, keys + 16 * (round - 2));
        }
    }
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    store_rows<Ops>(out, state, tweaks);
}

// count blocks in batches of Ops::width with keys replicated once per call,
// with XTS tweaks if unit_tweaks is not null (see UnitTweaks): each batch
// generates its tweak rows and XORs them while loading and storing. A final
// run of at least MinTail blocks takes one more batch through a buffer;
// shorter ones use Single, the backend's block function or inverse block
// function, which costs less per call than the batch divided by MinTail - 1.
template <PlaneOps Ops, unsigned MinTail, bool Inverse, BlockFunction Single, bool Tweaked>
MKV_INLINE void batches_in_planes(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                                  const UnitTweaks* unit_tweaks) {
    constexpr std::size_t width = Ops::width;
    std::size_t position = 0;
    const bool padded = count % width >= MinTail;
    if (count >= width || padded) {
        alignas(64) WideKey wide[wide_key_words];
        make_wide_keys<Ops>(keys, wide);
        if constexpr (Inverse && HasXor3<Ops>)
            equivalent_inverse_keys(wide);
        alignas(64) Block tweaks[width];
        const Ops ops;
        const auto batch = [&](const Byte* from, Byte* to, std::size_t blocks) MKV_INLINE_LAMBDA {
            const Byte* rows = nullptr;
            if constexpr (Tweaked) {
                fill_unit_tweaks(tweaks, blocks, *unit_tweaks, position);
                position += blocks;
                rows = tweaks[0].data();
            }
            if constexpr (Inverse)
                inverse_block_batch(ops, wide, from, to, rows);
            else
                block_batch(ops, wide, from, to, rows);
        };
        for (; count >= width; count -= width, in += 16 * width, out += 16 * width)
            batch(in, out, width);
        if (padded) {
            alignas(64) Byte buffer[16 * width] = {};
            std::memcpy(buffer, in, 16 * count);
            batch(buffer, buffer, count);
            std::memcpy(out, buffer, 16 * count);
            secure_zero(buffer, sizeof(buffer));
            count = 0;
        }
        secure_zero(wide, sizeof(wide));
        if constexpr (Tweaked)
            secure_zero(tweaks, sizeof(tweaks));
    }
    for (; count; --count, in += 16, out += 16) {
        Block block;
        std::memcpy(block.data(), in, 16);
        if constexpr (Tweaked)
            block = xor_block(block, unit_tweak(*unit_tweaks, position));
        block = Single(keys, block);
        if constexpr (Tweaked) {
            auto& tweak = unit_tweak(*unit_tweaks, position++);
            block = xor_block(block, tweak);
            double_tweak(tweak);
        }
        std::memcpy(out, block.data(), 16);
    }
}

// The engine's BlocksFunction and InverseBlocksFunction for a backend, over
// the same schedule. ECB and XTS get separate code, so that ECB pays
// nothing for the tweaks.
template <PlaneOps Ops, unsigned MinTail, BlockFunction Single>
MKV_INLINE void blocks_in_planes(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                                 const UnitTweaks* tweaks) {
    if (tweaks)
        batches_in_planes<Ops, MinTail, false, Single, true>(keys, in, out, count, tweaks);
    else
        batches_in_planes<Ops, MinTail, false, Single, false>(keys, in, out, count, nullptr);
}

template <PlaneOps Ops, unsigned MinTail, BlockFunction Single>
MKV_INLINE void inverse_blocks_in_planes(const Block* keys, const Byte* in, Byte* out,
                                         std::size_t count, const UnitTweaks* tweaks) {
    if (tweaks)
        batches_in_planes<Ops, MinTail, true, Single, true>(keys, in, out, count, tweaks);
    else
        batches_in_planes<Ops, MinTail, true, Single, false>(keys, in, out, count, nullptr);
}

} // namespace mkv::detail

#endif // INCLUDED_ARCH_BLOCK_PLANES_HPP_h3Vn8D
