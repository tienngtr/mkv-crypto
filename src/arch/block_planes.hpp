// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_BLOCK_PLANES_HPP_h3Vn8D
#define INCLUDED_ARCH_BLOCK_PLANES_HPP_h3Vn8D
// Batches of independent blocks for the modes that encrypt arbitrary
// blocks, such as ECB and XTS, shared by the SIMD backends like the CTR
// kernel in prefix_planes.hpp. A batch transposes Ops::width blocks into
// byte planes, runs every round on them and transposes them back; unlike
// CTR, no part of the first round pair is shared between the blocks. The
// inverse batches decrypt the same way with Ops::inverse_substitute.
#include "arch/prefix_planes.hpp"

#include <cstring>

namespace mkv::detail {

// All nine round pairs and the final key on byte planes.
template <class Ops>
MKV_INLINE void full_rounds(const Ops& ops, const WideKey* keys,
                            typename Ops::Vector (&state)[16]) {
    if constexpr (HasXor3<Ops>) {
        // Each MixWords adds the next round key, and the last one the final
        // key, as in prefix_rounds.
        round_pairs<Ops>(ops, state, keys);
        mix_words_keyed<Ops>(state, keys + 32);
        MKV_NO_LOOP_UNROLL
        for (unsigned round = 2; round < 18; round += 2) {
            round_pairs<Ops, true>(ops, state, keys + 16 * round);
            mix_words_keyed<Ops>(state, keys + 16 * (round + 2));
        }
    } else {
        MKV_NO_LOOP_UNROLL
        for (unsigned round = 0; round < 18; round += 2) {
            round_pairs<Ops>(ops, state, keys + 16 * round);
            mix_words<Ops>(state);
        }
        MKV_UNROLL
        for (unsigned i = 0; i < 16; ++i)
            state[i] ^= Ops::key(keys + 16 * 18 + i);
    }
}

// Encrypts Ops::width blocks from in to out, which may be in itself. Row i
// of the transposed state is byte i of the blocks that Ops::load_row puts in
// its lanes; the transpose is its own inverse, so store_row writes each
// block back where it came from.
template <PlaneOps Ops>
MKV_INLINE void block_batch(const Ops& ops, const WideKey* keys, const Byte* in, Byte* out) {
    typename Ops::Vector state[16], scratch[16];
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        state[i] = Ops::load_row(in + 16 * i);
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    full_rounds(ops, keys, state);
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        Ops::store_row(out + 16 * i, state[i]);
}

// The inverse of a round pair with the same wide keys, mirroring the SIMD
// forward steps one by one, including the folded S-box constant and any
// LFSR offset of Ops::xtime: MixWords undoes itself, each LFSR step runs
// backwards (from s1, s2, s3 and next, the dropped s0 is
// next ^ s2 ^ s3 ^ xtime(s1 ^ s3)), and the word rotations reverse.
template <class Ops>
MKV_INLINE void inverse_round_pair(const Ops& ops, typename Ops::Vector* state,
                                   const WideKey* keys) {
    mix_words<Ops>(state);
    typename Ops::Vector t[16];
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        t[i] = ops.inverse_substitute(state[i]) ^ Ops::key(keys + 16 + i);
    MKV_UNROLL
    for (unsigned w = 0; w < 4; ++w) {
        auto s0 = t[4 * w], s1 = t[4 * w + 1], s2 = t[4 * w + 2], s3 = t[4 * w + 3];
        MKV_UNROLL
        for (unsigned step = 0; step < 4; ++step) {
            const auto dropped = s3 ^ s1 ^ s2 ^ ops.xtime(s0 ^ s2);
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
    for (unsigned w = 0; w < 4; ++w) {
        MKV_UNROLL
        for (unsigned i = 0; i < 4; ++i) {
            const unsigned r = 4 * w + ((w + i) & 3);
            state[r] = ops.inverse_substitute(t[4 * w + i]) ^ Ops::key(keys + r);
        }
    }
}

// Decrypts Ops::width blocks from in to out, which may be in itself.
template <PlaneOps Ops>
MKV_INLINE void inverse_block_batch(const Ops& ops, const WideKey* keys, const Byte* in,
                                    Byte* out) {
    typename Ops::Vector state[16], scratch[16];
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        state[i] = Ops::load_row(in + 16 * i);
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        state[i] ^= Ops::key(keys + 16 * 18 + i);
    MKV_NO_LOOP_UNROLL
    for (unsigned round = 18; round > 0; round -= 2)
        inverse_round_pair(ops, state, keys + 16 * (round - 2));
    transpose_step<Ops, 1>(scratch, state);
    transpose_step<Ops, 2>(state, scratch);
    transpose_step<Ops, 4>(scratch, state);
    transpose_step<Ops, 8>(state, scratch);
    MKV_UNROLL
    for (unsigned i = 0; i < 16; ++i)
        Ops::store_row(out + 16 * i, state[i]);
}

// count blocks in batches of Ops::width with keys replicated once per call.
// A final run of at least MinTail blocks takes one more batch through a
// buffer; shorter ones go to tail(in, out, count).
template <PlaneOps Ops, unsigned MinTail, bool Inverse, class Tail>
MKV_INLINE void batches_in_planes(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                                  Tail tail) {
    constexpr std::size_t width = Ops::width;
    const bool padded = count % width >= MinTail;
    if (count >= width || padded) {
        alignas(64) WideKey wide[wide_key_words];
        make_wide_keys<Ops>(keys, wide);
        const Ops ops;
        const auto batch = [&](const Byte* from, Byte* to) MKV_INLINE_LAMBDA {
            if constexpr (Inverse)
                inverse_block_batch(ops, wide, from, to);
            else
                block_batch(ops, wide, from, to);
        };
        for (; count >= width; count -= width, in += 16 * width, out += 16 * width)
            batch(in, out);
        if (padded) {
            alignas(64) Byte buffer[16 * width] = {};
            std::memcpy(buffer, in, 16 * count);
            batch(buffer, buffer);
            std::memcpy(out, buffer, 16 * count);
            secure_zero(buffer, sizeof(buffer));
            count = 0;
        }
        secure_zero(wide, sizeof(wide));
    }
    if (count)
        tail(in, out, count);
}

// The engine's BlocksFunction for a backend. Final runs shorter than
// MinTail use Single, the backend's block function, which costs less per
// call than the batch divided by MinTail - 1.
template <PlaneOps Ops, unsigned MinTail, BlockFunction Single>
MKV_INLINE void blocks_in_planes(const Block* keys, const Byte* in, Byte* out, std::size_t count) {
    batches_in_planes<Ops, MinTail, false>(keys, in, out, count,
                                           [keys](const Byte* from, Byte* to, std::size_t n) {
                                               for (; n; --n, from += 16, to += 16) {
                                                   Block block;
                                                   std::memcpy(block.data(), from, 16);
                                                   block = Single(keys, block);
                                                   std::memcpy(to, block.data(), 16);
                                               }
                                           });
}

// The InverseBlocksFunction for a backend, over the same schedule as the
// forward batches. Final runs shorter than MinTail use Single, the
// backend's inverse block function.
template <PlaneOps Ops, unsigned MinTail, BlockFunction Single>
MKV_INLINE void inverse_blocks_in_planes(const Block* keys, const Byte* in, Byte* out,
                                         std::size_t count) {
    batches_in_planes<Ops, MinTail, true>(keys, in, out, count,
                                          [keys](const Byte* from, Byte* to, std::size_t n) {
                                              for (; n; --n, from += 16, to += 16) {
                                                  Block block;
                                                  std::memcpy(block.data(), from, 16);
                                                  block = Single(keys, block);
                                                  std::memcpy(to, block.data(), 16);
                                              }
                                          });
}

} // namespace mkv::detail

#endif // INCLUDED_ARCH_BLOCK_PLANES_HPP_h3Vn8D
