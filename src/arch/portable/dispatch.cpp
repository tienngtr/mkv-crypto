// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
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

backend::Ghash best_ghash() noexcept { return fallback_ghash; }

// Unreachable: nothing besides `portable` is ever available.
void setup_cipher(backend::Cipher, std::span<const Byte, 32>, CipherState&) noexcept {}

BlockBatches block_batches(backend::Cipher) noexcept { return {}; }

GhashFunction setup_ghash(backend::Ghash, GhashPowers&) noexcept { return portable_ghash; }

} // namespace mkv::detail::arch
