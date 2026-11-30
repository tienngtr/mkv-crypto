// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_DISPATCH_HPP_sXggDU
#define INCLUDED_ARCH_DISPATCH_HPP_sXggDU
// Interface implemented once per target architecture: src/arch/<arch>/ for
// accelerated targets, or src/arch/portable/ when the build has none.

#include <mkv/backend.hpp>
#include <mkv/types.hpp>

#include <span>

namespace mkv::detail {

struct GcmState;

}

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

// Fill the key schedule and the cipher engine, or the GHASH function and
// the extra powers of H, for an available architecture-specific choice. The
// GHASH setup runs after state.powers[0] holds H.
void setup_cipher(GcmState& state, const Key256& key) noexcept;
void setup_ghash(GcmState& state) noexcept;

} // namespace mkv::detail::arch

#endif // INCLUDED_ARCH_DISPATCH_HPP_sXggDU
