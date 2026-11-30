// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_DISPATCH_HPP_sXggDU
#define INCLUDED_ARCH_DISPATCH_HPP_sXggDU
// Interface implemented once per target architecture: src/arch/<arch>/ for
// accelerated targets, or src/arch/portable/ when the build has none.

#include "engine/engine.hpp"
#include "gcm/ghash.hpp"

#include <mkv/backend.hpp>
#include <mkv/types.hpp>

#include <span>

namespace mkv::detail::arch {

// Every implementation compiled into this build, starting with `portable`.
std::span<const backend::Cipher> ciphers() noexcept;
std::span<const backend::Ghash> ghashes() noexcept;

// Runtime support for an architecture-specific implementation. Never called
// with `automatic` or `portable`.
bool supported(backend::Cipher) noexcept;
bool supported(backend::Ghash) noexcept;

// The fastest available choice, which may be `portable`.
backend::Cipher best_cipher() noexcept;
backend::Ghash best_ghash() noexcept;

// Fills the key schedule and the engine for an available
// architecture-specific cipher.
void setup_cipher(backend::Cipher, const Key256& key, CipherState& cipher) noexcept;

// Fills the powers of H after powers[0], which holds H, for an available
// architecture-specific GHASH, and returns its function.
GhashFunction setup_ghash(backend::Ghash, GhashPowers& powers) noexcept;

} // namespace mkv::detail::arch

#endif // INCLUDED_ARCH_DISPATCH_HPP_sXggDU
