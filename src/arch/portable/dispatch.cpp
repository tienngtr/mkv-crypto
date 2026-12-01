// SPDX-License-Identifier: MIT
// Dispatch for builds without architecture-specific implementations.
#include "arch/dispatch.hpp"

#include <array>

namespace mkv::detail::arch {
namespace {

constexpr std::array cipher_list{backend::Cipher::portable};
constexpr std::array ghash_list{backend::Ghash::portable, backend::Ghash::portable_mul};

} // namespace

std::span<const backend::Cipher> ciphers() noexcept { return cipher_list; }

std::span<const backend::Ghash> ghashes() noexcept { return ghash_list; }

bool supported(backend::Cipher) noexcept { return false; }

bool supported(backend::Ghash) noexcept { return false; }

backend::Cipher best_cipher() noexcept { return backend::Cipher::portable; }

// WebAssembly engines compile i64.mul to the host's multiplication, which
// takes the same time for every operand on the 64-bit x86 and Arm cores that
// run them. Other targets may have multiplications whose time depends on the
// operands.
backend::Ghash best_ghash() noexcept {
#ifdef __wasm__
    return backend::Ghash::portable_mul;
#else
    return backend::Ghash::portable;
#endif
}

// Unreachable: nothing besides `portable` is ever available.
void setup_cipher(backend::Cipher, const Key256&, CipherState&) noexcept {}

GhashFunction setup_ghash(backend::Ghash, GhashPowers&) noexcept { return portable_ghash; }

} // namespace mkv::detail::arch
