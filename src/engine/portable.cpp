// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The engine of the portable cipher, which every build has: single blocks,
// a two-block CTR batch, and a four-block batch whose round keys are spread
// over the four blocks once per packet (the wide batch).

#include "common/bytes.hpp"
#include "common/compiler.hpp"
#include "engine/engine.hpp"

#include <algorithm>
#include <cstring>

namespace mkv::detail {
namespace {

static_assert(portable_quad_key_words <= wide_key_words);

void write_stream(const Block* stream, std::size_t size, Byte* out, const Byte* in) noexcept {
    if (in)
        xor_bytes(out, in, stream[0].data(), size);
    else
        std::memcpy(out, stream, size);
}

void portable_ctr2(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter,
                   Byte* out, const Byte* in) noexcept {
    const Block counters[2] = {counter_block(nonce, counter), counter_block(nonce, counter + 1)};
    Block stream[2];
    portable_pair(keys, counters, stream);
    write_stream(stream, sizeof(stream), out, in);
    secure_zero(stream, sizeof(stream));
}

// The engine's prefix is the counter block of the nonce, from which the
// wide batch builds its counter blocks.
Block portable_prefix(const Block*, const Iv96& nonce) noexcept { return counter_block(nonce, 0); }

void portable_wide_ctr4(const WideKey* wide, const Block& prefix, std::uint32_t counter, Byte* out,
                        const Byte* in) noexcept {
    Block counters[4];
    for (std::uint32_t b = 0; b < 4; ++b) {
        counters[b] = prefix;
        for (unsigned i = 0; i < 4; ++i)
            counters[b][12 + i] = static_cast<Byte>((counter + b) >> (24 - 8 * i));
    }
    Block stream[4];
    portable_quad(wide, counters, stream);
    write_stream(stream, sizeof(stream), out, in);
    secure_zero(stream, sizeof(stream));
}

// The four-block batch without prepared keys, for callers outside the CTR
// code, which uses the wide batch for every batch of four.
void portable_ctr4(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter,
                   Byte* out, const Byte* in) noexcept {
    alignas(64) WideKeys wide;
    portable_quad_keys(keys, wide.data());
    portable_wide_ctr4(wide.data(), counter_block(nonce, 0), counter, out, in);
    secure_zero(wide.data(), sizeof(wide));
}

// Relative costs, a single block at 100: a pair takes 1.6 to 1.8 single
// blocks on a SiFive U74 and on Zen 3+, and a batch of four 1.5 to 1.8.
// Spreading the round keys for the four-block batch costs about one more
// single block per packet, which the plan does not see, so the batch of
// four counts as 270: runs of two or three blocks use a pair.
constexpr CtrBatches portable_batches{
    {{.run = portable_ctr2, .width = 2, .cost = 170, .uses_prefix = false},
     {.run = portable_ctr4, .width = 4, .cost = 270, .uses_prefix = false}}
};

constexpr auto portable_plan = make_ctr_plan(portable_batches, 100);

constexpr WideBatch portable_wide{
    .width = 4,
    .batch_tail_blocks = 1,
    .wide_keys = portable_quad_keys,
    .run = portable_wide_ctr4,
};

} // namespace

void setup_portable(std::span<const Byte, 32> key, CipherState& state) noexcept {
    expand(key, state.keys, portable_double_round);
    portable_prepare(state.keys);
    state.engine = {
        .block = portable_block,
        .batches = portable_batches,
        .plan = &portable_plan,
        .prefix = portable_prefix,
        .wide = &portable_wide,
        // From 48 to 512 bytes, fast open makes valid packets up to 3%
        // faster and rejecting forgeries 20-58% faster than computing the
        // whole keystream first. Two blocks would need the batch of four
        // and its key spreading, where a pair and a block cost less, and
        // above 512 bytes valid packets gained under 0.3% while rejection
        // cost 6-7 us more on a SiFive U74, the batch with its keys against
        // a single E(J0) block.
        .fast_open = true,
        .fast_open_min_bytes = 48,
        .fast_open_max_bytes = 512,
    };
}

namespace {

// Independent blocks in batches of four, then a pair and a single block,
// with XTS tweaks if tweak is not null. Spreading the keys for the batch of
// four costs about a block, which four blocks repay over two pairs.
template <class Quad, class Pair, class Single>
void portable_run(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                  const UnitTweaks* unit_tweaks, Quad quad, Pair pair, Single single) noexcept {
    Block blocks[4], tweaks[4];
    std::size_t position = 0;
    const auto load = [&](std::size_t n) {
        std::memcpy(blocks, in, 16 * n);
        if (unit_tweaks) {
            fill_unit_tweaks(tweaks, n, *unit_tweaks, position);
            position += n;
            for (std::size_t b = 0; b < n; ++b)
                blocks[b] = xor_block(blocks[b], tweaks[b]);
        }
    };
    const auto store = [&](std::size_t n) {
        if (unit_tweaks)
            for (std::size_t b = 0; b < n; ++b)
                blocks[b] = xor_block(blocks[b], tweaks[b]);
        std::memcpy(out, blocks, 16 * n);
        in += 16 * n;
        out += 16 * n;
        count -= n;
    };
    if (count >= 4) {
        alignas(64) WideKeys wide;
        portable_quad_keys(keys, wide.data());
        while (count >= 4) {
            load(4);
            quad(wide.data(), blocks, blocks);
            store(4);
        }
        secure_zero(wide.data(), sizeof(wide));
    }
    if (count >= 2) {
        load(2);
        pair(keys, blocks, blocks);
        store(2);
    }
    if (count) {
        load(1);
        blocks[0] = single(keys, blocks[0]);
        store(1);
    }
    secure_zero(blocks, sizeof(blocks));
    secure_zero(tweaks, sizeof(tweaks));
}

} // namespace

void portable_blocks(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                     const UnitTweaks* tweaks) noexcept {
    portable_run(keys, in, out, count, tweaks, portable_quad, portable_pair, portable_block);
}

void portable_inverse_blocks(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                             const UnitTweaks* tweaks) noexcept {
    portable_run(keys, in, out, count, tweaks, portable_inverse_quad, portable_inverse_pair,
                 portable_inverse_block);
}

// The inverse cipher takes the same schedule as the forward one.
void setup_portable_inverse(std::span<const Byte, 32> key, InverseCipherState& state) noexcept {
    expand(key, state.keys, portable_double_round);
    portable_prepare(state.keys);
    state.blocks = [](const Block*, const Block* inverse_keys, const Byte* in, Byte* out,
                      std::size_t count, const UnitTweaks* tweaks) noexcept {
        portable_inverse_blocks(inverse_keys, in, out, count, tweaks);
    };
}

} // namespace mkv::detail
