// SPDX-License-Identifier: MIT
#ifndef INCLUDED_GCM_STATE_HPP_sXpgFV
#define INCLUDED_GCM_STATE_HPP_sXpgFV
// Internal key context behind mkv::Gcm and the GCM operations on it.

#include "common/compiler.hpp"
#include "engine/engine.hpp"
#include "gcm/ghash.hpp"

#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <span>

namespace mkv::detail::gcm {

struct State {
    CipherState cipher;
    alignas(16) GhashPowers powers;
    GhashFunction ghash;
    backend::Cipher cipher_backend;
    backend::Ghash ghash_backend;
};

// Expands the key and sets up the engine and GHASH for the named
// implementations, which must be available.
void initialize(State&, const Key256&, backend::Cipher, backend::Ghash) noexcept;

// Computes H with the engine and sets up the GHASH implementation named by
// state.ghash_backend.
void setup_ghash(State&) noexcept;

// The GCM limits: 2^32 - 2 blocks of data and 2^64 - 1 bits of AAD.
inline bool lengths_valid(std::uint64_t aad_size, std::uint64_t size) noexcept {
    constexpr std::uint64_t max_payload = (std::uint64_t{0xffffffff} - 1) * 16;
    constexpr std::uint64_t max_aad = std::numeric_limits<std::uint64_t>::max() / 8;
    return size <= max_payload && aad_size <= max_aad;
}

std::optional<Gcm::Tag> seal(const State&, const Iv96& nonce, std::span<const Byte> plaintext,
                             std::span<Byte> ciphertext, std::span<const Byte> aad) noexcept;
bool open(const State&, const Iv96& nonce, std::span<const Byte> ciphertext,
          std::span<Byte> plaintext, const Gcm::Tag& tag, std::span<const Byte> aad) noexcept;

// Gcm::seal_many and Gcm::open_many.
std::size_t seal_many(const State&, std::span<Gcm::SealRequest>) noexcept;
std::size_t open_many(const State&, std::span<Gcm::OpenRequest>) noexcept;

// GHASH of the padded AAD and data and the lengths block.
Block authenticate(const State&, std::span<const Byte> aad, std::span<const Byte> data) noexcept;

// Whether input and output are the same buffer or disjoint, as seal and open
// require. std::less gives a total order on pointers.
inline bool same_or_disjoint(std::span<const Byte> in, std::span<const Byte> out) noexcept {
    if (in.empty() || in.data() == out.data())
        return true;
    const std::less<const Byte*> before;
    return !before(in.data(), out.data() + out.size()) ||
           !before(out.data(), in.data() + in.size());
}

// The argument checks of seal and open.
inline bool arguments_valid(std::span<const Byte> in, std::span<const Byte> out,
                            std::span<const Byte> aad) noexcept {
    return out.size() == in.size() && lengths_valid(aad.size(), in.size()) &&
           same_or_disjoint(in, out);
}

// Compares in constant time.
inline bool tags_equal(const Block& expected, const Gcm::Tag& received) noexcept {
    unsigned difference = 0;
    for (std::size_t i = 0; i < expected.size(); ++i)
        difference |= expected[i] ^ received[i];
    // Require the complete reduction before using the authentication result.
    return value_barrier(difference) == 0;
}

} // namespace mkv::detail::gcm

#endif // INCLUDED_GCM_STATE_HPP_sXpgFV
