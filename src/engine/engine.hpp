// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ENGINE_ENGINE_HPP_p4Wq8e
#define INCLUDED_ENGINE_ENGINE_HPP_p4Wq8e
// The interface between the modes and the architecture kernels. Each
// architecture describes its MKV-128 kernels as a CipherEngine; the modes
// only see the block cipher through it, so they can also be tested with
// another 128-bit block cipher such as AES.

#include "mkv128/mkv128.hpp"

#include <mkv/backend.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace mkv::detail {

// Writes `width` keystream blocks E(nonce || counter + i) to out, or XORs
// them into in and writes the result if in is not null. prefix holds the
// engine's per-nonce precomputation, if any.
using CtrBatchFunction = void (*)(const Block* keys, const Iv96& nonce, const Block& prefix,
                                  std::uint32_t counter, Byte* out, const Byte* in) noexcept;

struct CtrBatch {
    CtrBatchFunction run = nullptr;
    unsigned width = 0;
    // The relative time of one call, in the unit of the block cost passed
    // to make_ctr_plan.
    unsigned cost = 0;
    // Whether run reads the engine's per-nonce prefix.
    bool uses_prefix = true;
};

inline constexpr unsigned max_batch_width = 64;

using CtrBatches = std::array<CtrBatch, 3>;

// The cheapest way to compute runs of keystream blocks with an engine's
// batches and single blocks, from make_ctr_plan. A run of n < limit blocks
// starts with batches[next[n]], or uses single blocks only if next[n] is
// single_blocks. Longer runs start with the widest batch. preceding[n]
// tells whether one more block before the run, such as GCM's E(J0), costs
// less than a separate block call.
struct CtrPlan {
    static constexpr std::uint8_t single_blocks = 3;
    unsigned limit = 0;
    std::uint8_t widest = 0;
    std::array<std::uint8_t, 2 * max_batch_width + 2> next{};
    std::array<bool, 2 * max_batch_width + 2> preceding{};
};

// Finds the cheapest plans by dynamic programming, preferring batches and
// wider batches on ties, so that single blocks come last.
// Unused batches have width 0; comparing function pointers is not a
// constant expression for GCC with sanitizers.
constexpr CtrPlan make_ctr_plan(const CtrBatches& batches, std::uint64_t block_cost) {
    CtrPlan plan;
    unsigned widest = 0;
    for (std::uint8_t i = 0; i < batches.size(); ++i)
        if (batches[i].width > widest) {
            widest = batches[i].width;
            plan.widest = i;
        }
    plan.limit = 2 * widest + 2;
    std::array<std::uint64_t, 2 * max_batch_width + 3> best{};
    for (unsigned n = 1; n <= plan.limit; ++n) {
        best[n] = best[n - 1] + block_cost;
        std::uint8_t choice = CtrPlan::single_blocks;
        for (std::uint8_t i = 0; i < batches.size(); ++i) {
            if (!batches[i].width)
                continue;
            const auto cost = batches[i].cost + best[n - std::min(n, batches[i].width)];
            if (cost < best[n] || (cost == best[n] && (choice == CtrPlan::single_blocks ||
                                                       batches[i].width > batches[choice].width))) {
                best[n] = cost;
                choice = i;
            }
        }
        if (n < plan.limit)
            plan.next[n] = choice;
    }
    plan.next[0] = CtrPlan::single_blocks;
    for (unsigned n = 0; n < plan.limit; ++n)
        plan.preceding[n] = best[n + 1] < best[n] + block_cost;
    return plan;
}

// Per-nonce precomputation shared by an engine's CTR batches, and the same
// for several nonces at once.
using PrefixFunction = Block (*)(const Block* keys, const Iv96& nonce) noexcept;
using PrefixesFunction = void (*)(const Block* keys, const Iv96* nonces, Block* prefixes,
                                  std::size_t count) noexcept;

// Round keys with every byte replicated into a 32-bit word: wide[16 * r + i]
// holds byte i of round key r. A 32-bit broadcast from memory is a pure
// load, unlike a byte broadcast, which also needs the shuffle port. The
// batch kernels take them, prepared once per packet.
using WideKey = std::uint32_t;
inline constexpr unsigned wide_key_words = 16 * round_keys;
using WideKeys = std::array<WideKey, wide_key_words>;

using WideKeysFunction = void (*)(const Block* keys, WideKey* wide) noexcept;
// Like CtrBatchFunction, with wide keys.
using WideCtrFunction = void (*)(const WideKey* wide, const Block& prefix, std::uint32_t counter,
                                 Byte* out, const Byte* in) noexcept;
// Writes width keystream blocks: block i is E(nonce_i || counters[i]), where
// prefixes[i] is the engine's prefix of nonce_i.
using LanesFunction = void (*)(const WideKey* wide, const Block* prefixes,
                               const std::uint32_t* counters, Byte* out) noexcept;

// The per-packet context of the wide batches.
struct WideContext {
    alignas(64) WideKeys keys;
    Block prefix;
};

// Batches with wide keys, prepared once per packet. CTR uses them for every
// batch of their width.
struct WideBatch {
    unsigned width;
    // In fast open, final runs longer than this many blocks use one more
    // batch; shorter ones use the block function.
    unsigned batch_tail_blocks;
    WideKeysFunction wide_keys;
    WideCtrFunction run;
};

// Keystream batches with a nonce per lane, which pack the blocks of several
// short packets into one batch.
struct LaneBatch {
    unsigned width;
    WideKeysFunction wide_keys;
    LanesFunction run;
};

// Encrypts, or for an inverse cipher decrypts, count independent blocks
// from in to out, which is in itself or disjoint from it.
using BlocksFunction = void (*)(const Block* keys, const Byte* in, Byte* out,
                                std::size_t count) noexcept;

struct CipherEngine {
    BlockFunction block = nullptr;
    // Batches, unused entries empty, and how to use them; without a plan
    // the CTR code uses single blocks only.
    CtrBatches batches{};
    const CtrPlan* plan = nullptr;
    PrefixFunction prefix = nullptr;     // may be null; needed by wide and lanes
    PrefixesFunction prefixes = nullptr; // may be null
    const WideBatch* wide = nullptr;     // may be null
    const LaneBatch* lanes = nullptr;    // may be null
    // Whether opening, in the default build, verifies the tag with E(J0)
    // from the same wide batch as the first width - 1 payload keystream
    // blocks. That speeds up valid packets and adds a batch to rejecting
    // forgeries. Needs wide.
    bool fast_open = false;
    // The ciphertext sizes in bytes that fast open handles: from half a
    // wide batch, or fast_open_min_bytes if more, up to fast_open_max_bytes
    // unless it is 0. 16 bits each keep them in the padding after fast_open,
    // within the fixed size of a Gcm.
    std::uint16_t fast_open_min_bytes = 0;
    std::uint16_t fast_open_max_bytes = 0;
};

// A key schedule in the engine's layout and the engine that uses it.
struct CipherState {
    alignas(16) Schedule keys;
    CipherEngine engine;
};

// Decrypts count independent blocks from in to out, which is in itself or
// disjoint from it, with the forward cipher's schedule keys or the inverse
// cipher's schedule inverse_keys, or both.
using InverseBlocksFunction = void (*)(const Block* keys, const Block* inverse_keys, const Byte* in,
                                       Byte* out, std::size_t count) noexcept;

// The inverse cipher: the portable inverse cipher's schedule, which the
// SIMD inverse batches use for runs too short for a batch, and the function
// that decrypts.
struct InverseCipherState {
    alignas(16) Schedule keys;
    InverseBlocksFunction blocks = nullptr;
};

// The cipher of the modes of independent blocks, such as ECB: the engine,
// a batch function over its key schedule, and the inverse cipher. It is
// separate from CipherState so that the key contexts of GCM and CTR, which
// never use the batches, keep their fixed sizes.
struct BlockCipherState {
    CipherState cipher;
    // May be null, in which case the engine's block function runs per block.
    BlocksFunction blocks = nullptr;
    InverseCipherState inverse;
};

// The portable cipher's engine, which every build has.
void setup_portable(const Key256& key, CipherState& state) noexcept;
void setup_portable_inverse(const Key256& key, InverseCipherState& state) noexcept;
// The portable cipher's batches of independent blocks.
void portable_blocks(const Block* keys, const Byte* in, Byte* out, std::size_t count) noexcept;
// The portable inverse cipher's batches over its schedule from
// setup_portable_inverse.
void portable_inverse_blocks(const Block* inverse_keys, const Byte* in, Byte* out,
                             std::size_t count) noexcept;

// Expands the key and sets up the engine for an available cipher other
// than `automatic`, the portable one or one of the architecture's.
void setup_cipher(backend::Cipher cipher, const Key256& key, CipherState& state) noexcept;

// The same with block batches and the inverse cipher. The SIMD inverse
// batches take the forward schedule and, for short runs, the portable
// inverse cipher's.
void setup_block_cipher(backend::Cipher cipher, const Key256& key,
                        BlockCipherState& state) noexcept;

// Encrypts count blocks from in to out, which is in itself or disjoint.
inline void encrypt_blocks(const BlockCipherState& state, const Byte* in, Byte* out,
                           std::size_t count) noexcept {
    const auto* keys = state.cipher.keys.data();
    if (state.blocks) {
        state.blocks(keys, in, out, count);
        return;
    }
    for (std::size_t i = 0; i < count; ++i) {
        Block block;
        std::memcpy(block.data(), in + 16 * i, 16);
        block = state.cipher.engine.block(keys, block);
        std::memcpy(out + 16 * i, block.data(), 16);
    }
}

inline void decrypt_blocks(const BlockCipherState& state, const Byte* in, Byte* out,
                           std::size_t count) noexcept {
    state.inverse.blocks(state.cipher.keys.data(), state.inverse.keys.data(), in, out, count);
}

} // namespace mkv::detail

#endif // INCLUDED_ENGINE_ENGINE_HPP_p4Wq8e
