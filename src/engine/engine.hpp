// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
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
#include <span>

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
// prefixes[i] is the engine's prefix of nonce_i. Packets that share lane
// batches have at most 2 * max_batch_width blocks, so each counter is one
// byte; counters is aligned to 64 bytes.
using LanesFunction = void (*)(const WideKey* wide, const Block* prefixes, const Byte* counters,
                               Byte* out) noexcept;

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

// Multiplies an XTS tweak by x in GF(2^128) with IEEE 1619's byte order, in
// which byte 0 holds the lowest coefficients: a one-bit shift of the
// 128-bit little-endian value, with x^128 = x^7 + x^2 + x + 1 (0x87) folded
// into the low byte.
inline void double_tweak(Block& tweak) noexcept {
    const auto load = [&](unsigned at) {
        std::uint64_t value = 0;
        for (unsigned i = 0; i < 8; ++i)
            value |= std::uint64_t{tweak[at + i]} << (8 * i);
        return value;
    };
    const auto store = [&](std::uint64_t value, unsigned at) {
        for (unsigned i = 0; i < 8; ++i)
            tweak[at + i] = static_cast<Byte>(value >> (8 * i));
    };
    const auto low = load(0), high = load(8);
    store(low << 1 ^ (0x87u & (0u - (high >> 63))), 0);
    store(high << 1 | low >> 63, 8);
}

// Writes tweak, tweak * x, ..., tweak * x^(count - 1) to tweaks and leaves
// tweak multiplied by x^count, with the tweak in two 64-bit registers
// between the stores.
inline void fill_tweaks(Block* tweaks, std::size_t count, Block& tweak) noexcept {
    std::uint64_t low = 0, high = 0;
    for (unsigned i = 0; i < 8; ++i) {
        low |= std::uint64_t{tweak[i]} << (8 * i);
        high |= std::uint64_t{tweak[8 + i]} << (8 * i);
    }
    const auto store = [](std::uint64_t value, Byte* bytes) {
        for (unsigned i = 0; i < 8; ++i)
            bytes[i] = static_cast<Byte>(value >> (8 * i));
    };
    for (std::size_t b = 0; b < count; ++b) {
        store(low, tweaks[b].data());
        store(high, tweaks[b].data() + 8);
        const auto carry = 0x87u & (0u - (high >> 63));
        high = high << 1 | low >> 63;
        low = low << 1 ^ carry;
    }
    store(low, tweak.data());
    store(high, tweak.data() + 8);
}

// The XTS tweaks of a run of blocks in consecutive data units of
// unit_blocks blocks: block i of the run is XORed before and after the
// cipher with units[k] * x^j for k = i / unit_blocks and j = i % unit_blocks,
// and each units[k] is left multiplied by x once per block of unit k. One
// data unit is {&tweak, count}.
struct UnitTweaks {
    Block* units;
    std::size_t unit_blocks;
};

// Writes the tweaks of count blocks from block position of the run to rows.
inline void fill_unit_tweaks(Block* rows, std::size_t count, const UnitTweaks& tweaks,
                             std::size_t position) noexcept {
    while (count) {
        const auto unit = position / tweaks.unit_blocks;
        const auto left = tweaks.unit_blocks - position % tweaks.unit_blocks;
        const auto n = count < left ? count : left;
        fill_tweaks(rows, n, tweaks.units[unit]);
        rows += n;
        count -= n;
        position += n;
    }
}

// The tweak of block position of the run, to XOR around one block; the
// caller then advances it with double_tweak.
inline Block& unit_tweak(const UnitTweaks& tweaks, std::size_t position) noexcept {
    return tweaks.units[position / tweaks.unit_blocks];
}

// Encrypts, or for an inverse cipher decrypts, count independent blocks
// from in to out, which is in itself or disjoint from it, with the XTS
// tweaks of UnitTweaks if tweaks is not null.
using BlocksFunction = void (*)(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                                const UnitTweaks* tweaks) noexcept;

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
                                       Byte* out, std::size_t count,
                                       const UnitTweaks* tweaks) noexcept;

// The inverse cipher: its own schedule, if it needs one (the portable
// inverse cipher does; the SIMD ones take the forward schedule), and the
// function that decrypts.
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
void setup_portable(std::span<const Byte, 32> key, CipherState& state) noexcept;
void setup_portable_inverse(std::span<const Byte, 32> key, InverseCipherState& state) noexcept;
// The portable cipher's batches of independent blocks.
void portable_blocks(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                     const UnitTweaks* tweaks) noexcept;
// The portable inverse cipher's batches over its schedule from
// setup_portable_inverse.
void portable_inverse_blocks(const Block* inverse_keys, const Byte* in, Byte* out,
                             std::size_t count, const UnitTweaks* tweaks) noexcept;

// Expands the key and sets up the engine for an available cipher other
// than `automatic`, the portable one or one of the architecture's.
void setup_cipher(backend::Cipher cipher, std::span<const Byte, 32> key,
                  CipherState& state) noexcept;

// The batch function for independent blocks over the schedule that
// setup_cipher fills for cipher.
BlocksFunction block_batch_function(backend::Cipher cipher) noexcept;

// The same with block batches and the inverse cipher.
void setup_block_cipher(backend::Cipher cipher, std::span<const Byte, 32> key,
                        BlockCipherState& state) noexcept;

// Encrypts or decrypts count blocks from in to out, which is in itself or
// disjoint, with XTS tweaks if tweaks is not null.
inline void encrypt_blocks(const BlockCipherState& state, const Byte* in, Byte* out,
                           std::size_t count, const UnitTweaks* tweaks = nullptr) noexcept {
    const auto* keys = state.cipher.keys.data();
    if (state.blocks) {
        state.blocks(keys, in, out, count, tweaks);
        return;
    }
    for (std::size_t i = 0; i < count; ++i) {
        Block block;
        std::memcpy(block.data(), in + 16 * i, 16);
        if (tweaks)
            block = xor_block(block, unit_tweak(*tweaks, i));
        block = state.cipher.engine.block(keys, block);
        if (tweaks) {
            auto& tweak = unit_tweak(*tweaks, i);
            block = xor_block(block, tweak);
            double_tweak(tweak);
        }
        std::memcpy(out + 16 * i, block.data(), 16);
    }
}

inline void decrypt_blocks(const BlockCipherState& state, const Byte* in, Byte* out,
                           std::size_t count, const UnitTweaks* tweaks = nullptr) noexcept {
    state.inverse.blocks(state.cipher.keys.data(), state.inverse.keys.data(), in, out, count,
                         tweaks);
}

} // namespace mkv::detail

#endif // INCLUDED_ENGINE_ENGINE_HPP_p4Wq8e
