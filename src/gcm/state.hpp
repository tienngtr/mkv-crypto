// SPDX-License-Identifier: MIT
#ifndef INCLUDED_GCM_STATE_HPP_sXpgFV
#define INCLUDED_GCM_STATE_HPP_sXpgFV
// Internal key context behind mkv::Gcm. The GCM code only sees the block
// cipher through CipherEngine, so it can also be tested with another 128-bit
// block cipher such as AES. Each architecture describes its MKV-128 kernels
// as an engine.

#include "gcm/ghash.hpp"
#include "mkv128/mkv128.hpp"

#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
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

// The cheapest way to compute runs of keystream blocks with an engine's
// batches and single blocks, from make_ctr_plan. A run of n < limit blocks
// starts with batches[next[n]], or uses single blocks only if next[n] is
// single_blocks. Longer runs start with the widest batch. tag[n] tells
// whether one more block for E(J0) costs less than a separate block call.
struct CtrPlan {
    static constexpr std::uint8_t single_blocks = 3;
    unsigned limit = 0;
    std::uint8_t widest = 0;
    std::array<std::uint8_t, 2 * max_batch_width + 2> next{};
    std::array<bool, 2 * max_batch_width + 2> tag{};
};

// Finds the cheapest plans by dynamic programming, preferring batches and
// wider batches on ties, so that single blocks come last.
// Unused batches have width 0; comparing function pointers is not a
// constant expression for GCC with sanitizers.
constexpr CtrPlan make_ctr_plan(const std::array<CtrBatch, 3>& batches, std::uint64_t block_cost) {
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
        plan.tag[n] = best[n + 1] < best[n] + block_cost;
    return plan;
}

// Per-nonce precomputation shared by an engine's CTR batches, and the same
// for several nonces at once.
using PrefixFunction = Block (*)(const Block* keys, const Iv96& nonce) noexcept;
using PrefixesFunction = void (*)(const Block* keys, const Iv96* nonces, Block* prefixes,
                                  std::size_t count) noexcept;

// Scratch space for FastOpen, such as round keys in another layout.
struct alignas(64) KeystreamContext {
    std::array<Byte, 1280> bytes;
};

// An open path that verifies the tag with E(J0) taken from the same batch as
// the first width - 1 payload keystream blocks.
struct FastOpen {
    unsigned width;
    // Final runs longer than this many blocks use one more batch; shorter
    // ones use the block function.
    unsigned batch_tail_blocks;
    void (*setup)(const Block* keys, const Iv96& nonce, KeystreamContext&) noexcept;
    // Like CtrBatchFunction, with the keys and prefix taken from the context.
    void (*run)(const KeystreamContext&, std::uint32_t counter, Byte* out, const Byte* in) noexcept;
};

// Keystream batches with a nonce per lane, which pack the blocks of several
// short packets into one batch.
struct LaneBatch {
    unsigned width;
    void (*setup)(const Block* keys, KeystreamContext&) noexcept;
    // Writes width keystream blocks: block i is E(nonce_i || counters[i]),
    // where prefixes[i] is the engine's prefix of nonce_i.
    void (*run)(const KeystreamContext&, const Block* prefixes, const std::uint32_t* counters,
                Byte* out) noexcept;
};

struct CipherEngine {
    BlockFunction block = nullptr;
    // Batches, unused entries empty, and how to use them; without a plan
    // the CTR code uses single blocks only.
    std::array<CtrBatch, 3> batches{};
    const CtrPlan* plan = nullptr;
    PrefixFunction prefix = nullptr;     // may be null
    PrefixesFunction prefixes = nullptr; // may be null
    const FastOpen* fast_open = nullptr; // may be null
    const LaneBatch* lanes = nullptr;    // may be null; needs prefix
};

struct GcmState {
    // Round keys in the engine's layout.
    alignas(16) Schedule keys;
    // H, or the powers of H for carryless-multiply GHASH implementations,
    // in a layout of their own.
    alignas(16) std::array<Block, 8> powers;
    CipherEngine engine;
    GhashFunction ghash;
    backend::Cipher cipher;
    backend::Ghash ghash_backend;
};

// Expands the key and sets up the engine and GHASH for the named
// implementations, which must be available.
void gcm_initialize(GcmState&, const Key256&, backend::Cipher, backend::Ghash) noexcept;

// Computes H with the engine and sets up the GHASH implementation named by
// state.ghash_backend.
void gcm_setup_ghash(GcmState&) noexcept;

std::optional<Gcm::Tag> gcm_seal(const GcmState&, const Iv96& nonce,
                                 std::span<const Byte> plaintext, std::span<Byte> ciphertext,
                                 std::span<const Byte> aad) noexcept;
// Gcm::seal_many and Gcm::open_many.
std::size_t gcm_seal_many(const GcmState&, std::span<Gcm::SealRequest>) noexcept;
std::size_t gcm_open_many(const GcmState&, std::span<Gcm::OpenRequest>) noexcept;

bool gcm_open(const GcmState&, const Iv96& nonce, std::span<const Byte> ciphertext,
              std::span<Byte> plaintext, const Gcm::Tag& tag, std::span<const Byte> aad) noexcept;

bool gcm_lengths_valid(std::uint64_t aad_size, std::uint64_t size) noexcept;

} // namespace mkv::detail

#endif // INCLUDED_GCM_STATE_HPP_sXpgFV
