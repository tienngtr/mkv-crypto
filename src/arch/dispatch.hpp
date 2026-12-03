// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_DISPATCH_HPP_sXggDU
#define INCLUDED_ARCH_DISPATCH_HPP_sXggDU
// Interface implemented once per target architecture: src/arch/<arch>/ for
// accelerated targets, or src/arch/portable/ when the build has none.

#include "engine/engine.hpp"
#include "gcm/ghash.hpp"

#include <mkv/backend.hpp>
#include <mkv/types.hpp>

#include <optional>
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

// The requested implementation, or the fastest available one for
// `automatic`. Returns nothing if the requested one is unavailable.
inline std::optional<backend::Cipher> choose(backend::Cipher cipher) noexcept {
    if (cipher == backend::Cipher::automatic)
        return best_cipher();
    if (!backend::available(cipher))
        return std::nullopt;
    return cipher;
}

inline std::optional<backend::Ghash> choose(backend::Ghash ghash) noexcept {
    if (ghash == backend::Ghash::automatic)
        return best_ghash();
    if (!backend::available(ghash))
        return std::nullopt;
    return ghash;
}

// The GHASH that best_ghash returns without carryless multiplication.
// `portable_mul` needs 64-bit multiplication that takes the same time for
// every operand, as on x86-64 and AArch64 cores, where the other kernels
// already assume the same of addition, XOR and table lookups in registers.
// WebAssembly engines compile i64.mul to the host's multiplication, and
// browsers and Node.js run mainly on those cores. Other targets keep the
// bit-serial GHASH.
inline constexpr backend::Ghash fallback_ghash =
#if defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64) ||         \
    defined(__wasm__)
    backend::Ghash::portable_mul;
#else
    backend::Ghash::portable;
#endif

// Fills the key schedule and the engine for an available
// architecture-specific cipher.
void setup_cipher(backend::Cipher, std::span<const Byte, 32> key, CipherState& cipher) noexcept;

// The batch functions for independent blocks of an available
// architecture-specific cipher, both over the key schedule setup_cipher
// fills.
struct BlockBatches {
    BlocksFunction encrypt;
    InverseBlocksFunction decrypt;
};

BlockBatches block_batches(backend::Cipher) noexcept;

// Fills the powers of H after powers[0], which holds H, for an available
// architecture-specific GHASH, and returns its function.
GhashFunction setup_ghash(backend::Ghash, GhashPowers& powers) noexcept;

} // namespace mkv::detail::arch

#endif // INCLUDED_ARCH_DISPATCH_HPP_sXggDU
