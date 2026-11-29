// SPDX-License-Identifier: MIT
#ifndef INCLUDED_GCM_STATE_HPP_sXpgFV
#define INCLUDED_GCM_STATE_HPP_sXpgFV
// Internal key context behind mkv::Gcm and the hooks through which an
// architecture accelerates it.

#include "gcm/ghash.hpp"
#include "mkv128/mkv128.hpp"

#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>

#include <cstddef>
#include <cstdint>

namespace mkv::detail {

struct GcmState;

// The keystream part of a CTR run, starting at the given counter. A tag_mask
// that is not null receives E(J0); the hook may produce it from a spare lane
// and then clears the pointer.
struct CtrRun {
    const Byte* in;
    Byte* out;
    std::size_t size;
    std::uint32_t counter;
    Block* tag_mask;
};

// Processes a leading part of a CTR run with SIMD kernels and advances the
// run past it. The portable code finishes the remaining blocks.
using CtrHook = void (*)(const GcmState&, const Iv96&, CtrRun&) noexcept;

// A complete open for inputs that an architecture handles specially.
enum class OpenResult : std::uint8_t { rejected, accepted, not_handled };
using OpenHook = OpenResult (*)(const GcmState&, const Iv96&, std::span<const Byte> aad,
                                const Byte* in, Byte* out, std::size_t size,
                                const Gcm::Tag& tag) noexcept;

struct GcmState {
    alignas(16) Schedule keys;
    // H, and for carryless-multiply GHASH implementations H^2..H^4.
    alignas(16) std::array<Block, 4> powers;
    BlockFunction block;
    GhashFunction ghash;
    CtrHook ctr;   // may be null
    OpenHook open; // may be null
    backend::Cipher cipher;
    backend::Ghash ghash_backend;
};

// GHASH over the AAD and ciphertext, including the length block.
Block gcm_authenticate(const GcmState&, std::span<const Byte> aad, const Byte* data,
                       std::size_t size) noexcept;
bool gcm_lengths_valid(std::uint64_t aad_size, std::uint64_t size) noexcept;
} // namespace mkv::detail

#endif // INCLUDED_GCM_STATE_HPP_sXpgFV
