// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_GCM_STATE_HPP_sXpgFV
#define INCLUDED_GCM_STATE_HPP_sXpgFV
// Internal key context behind mkv::Gcm and the GCM operations on it.

#include "common/bytes.hpp"
#include "engine/engine.hpp"
#include "gcm/ghash.hpp"

#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <type_traits>

namespace mkv::detail::gcm {

struct State {
    CipherState cipher;
    alignas(16) GhashPowers powers;
    GhashFunction ghash;
    backend::Cipher cipher_backend;
    backend::Ghash ghash_backend;
};

// Expands the key and sets up the engine and GHASH for the named
// implementations, which must be available and not `automatic`.
void initialize(State&, std::span<const Byte, 32>, backend::Cipher, backend::Ghash) noexcept;

// Computes H with the engine and sets up the GHASH implementation named by
// state.ghash_backend.
void setup_ghash(State&) noexcept;

// The counter of the first payload block. Counter 1 gives the tag mask
// E(J0). ctr takes it as a type, which costs no argument register.
using PayloadCounter = std::integral_constant<std::uint32_t, 2>;
inline constexpr std::uint32_t payload_counter = PayloadCounter::value;

// The GCM limits: 2^32 - 2 blocks of data and 2^64 - 1 bits of AAD.
inline bool lengths_valid(std::uint64_t aad_size, std::uint64_t size) noexcept {
    constexpr std::uint64_t max_payload = (std::uint64_t{0xffffffff} - 1) * 16;
    constexpr std::uint64_t max_aad = std::numeric_limits<std::uint64_t>::max() / 8;
    return size <= max_payload && aad_size <= max_aad;
}

std::optional<Gcm::Tag> seal(const State&, const Iv96& nonce, std::span<const Byte> plaintext,
                             std::span<Byte> ciphertext, std::span<const Byte> aad) noexcept;
bool open(const State&, const Iv96& nonce, std::span<const Byte> ciphertext, const Gcm::Tag& tag,
          std::span<Byte> plaintext, std::span<const Byte> aad) noexcept;

// The GMAC tag of data, which is GCM's tag of an empty plaintext with data
// as AAD.
Block gmac(const State&, const Iv96& nonce, std::span<const Byte> data) noexcept;

// Gcm::seal_many and Gcm::open_many.
std::size_t seal_many(const State&, std::span<Gcm::SealRequest>) noexcept;
std::size_t open_many(const State&, std::span<Gcm::OpenRequest>) noexcept;

// GHASH of the padded AAD and data and the lengths block.
Block authenticate(const State&, std::span<const Byte> aad, std::span<const Byte> data) noexcept;

// Every GHASH call ends with a reduction, so authenticate copies short
// packets into one buffer and hashes them in one call, and hashes the last
// partial block of longer ones with the lengths block.
inline constexpr std::size_t single_pass_bytes = 160;

inline bool single_pass(std::span<const Byte> aad, std::span<const Byte> data) noexcept {
    return aad.size() <= single_pass_bytes && data.size() <= single_pass_bytes - aad.size();
}

// The size of hash_input's output for a packet that fits single_pass: the
// padded AAD and data and the lengths block.
inline constexpr std::size_t hash_input_bytes = single_pass_bytes + 32;

// Writes the padded AAD and data and the lengths block to out and returns
// their number of blocks, which GHASH takes in one call.
std::size_t hash_input(Byte* out, std::span<const Byte> aad, std::span<const Byte> data) noexcept;

// The argument checks of seal and open.
inline bool arguments_valid(std::span<const Byte> in, std::span<const Byte> out,
                            std::span<const Byte> aad) noexcept {
    return out.size() == in.size() && lengths_valid(aad.size(), in.size()) &&
           same_or_disjoint(in, out);
}

} // namespace mkv::detail::gcm

#endif // INCLUDED_GCM_STATE_HPP_sXpgFV
