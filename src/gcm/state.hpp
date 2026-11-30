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
};

// Per-nonce precomputation shared by an engine's CTR batches.
using PrefixFunction = Block (*)(const Block* keys, const Iv96& nonce) noexcept;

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
    // Batches in ascending width, unused entries empty. A run of at least
    // min_batch_blocks blocks uses them.
    std::array<CtrBatch, 3> batches{};
    unsigned min_batch_blocks = 0;
    PrefixFunction prefix = nullptr;     // may be null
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
// One packet of gcm_seal_many. The buffers of different jobs must not
// overlap; tag receives the result of gcm_seal for the job.
struct SealJob {
    Iv96 nonce;
    std::span<const Byte> plaintext;
    std::span<Byte> ciphertext;
    std::span<const Byte> aad;
    std::optional<Gcm::Tag> tag;
};

// Seals every job like gcm_seal. Short packets share keystream batches when
// the engine has lane batches.
void gcm_seal_many(const GcmState&, std::span<SealJob> jobs) noexcept;

bool gcm_open(const GcmState&, const Iv96& nonce, std::span<const Byte> ciphertext,
              std::span<Byte> plaintext, const Gcm::Tag& tag, std::span<const Byte> aad) noexcept;

bool gcm_lengths_valid(std::uint64_t aad_size, std::uint64_t size) noexcept;
} // namespace mkv::detail

#endif // INCLUDED_GCM_STATE_HPP_sXpgFV
