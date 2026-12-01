// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_BLOCK_PLANES_HPP_h3Vn8D
#define INCLUDED_ARCH_BLOCK_PLANES_HPP_h3Vn8D
// Batches of independent blocks for the modes that encrypt arbitrary
// blocks, such as ECB and XTS, shared by the SIMD backends like the CTR
// kernel in prefix_planes.hpp. A batch transposes Ops::width blocks into
// byte planes, runs every round on them and transposes them back; unlike
// CTR, no part of the first round pair is shared between the blocks.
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

// The engine's BlocksFunction for a backend: count blocks in batches of
// Ops::width with keys replicated once per call. A final run of at least
// MinTail blocks takes one more batch through a buffer; shorter ones use
// Single, the backend's block function, which costs less per call than the
// batch divided by MinTail - 1.
template <PlaneOps Ops, unsigned MinTail, BlockFunction Single>
MKV_INLINE void blocks_in_planes(const Block* keys, const Byte* in, Byte* out, std::size_t count) {
    constexpr std::size_t width = Ops::width;
    const bool padded = count % width >= MinTail;
    if (count >= width || padded) {
        alignas(64) WideKey wide[wide_key_words];
        make_wide_keys<Ops>(keys, wide);
        const Ops ops;
        for (; count >= width; count -= width, in += 16 * width, out += 16 * width)
            block_batch(ops, wide, in, out);
        if (padded) {
            alignas(64) Byte buffer[16 * width] = {};
            std::memcpy(buffer, in, 16 * count);
            block_batch(ops, wide, buffer, buffer);
            std::memcpy(out, buffer, 16 * count);
            secure_zero(buffer, sizeof(buffer));
            count = 0;
        }
        secure_zero(wide, sizeof(wide));
    }
    for (; count; --count, in += 16, out += 16) {
        Block block;
        std::memcpy(block.data(), in, 16);
        block = Single(keys, block);
        std::memcpy(out, block.data(), 16);
    }
}

} // namespace mkv::detail

#endif // INCLUDED_ARCH_BLOCK_PLANES_HPP_h3Vn8D
