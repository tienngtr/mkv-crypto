// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include "arch/dispatch.hpp"

#include <mkv/backend.hpp>

namespace mkv::backend {

bool available(Cipher cipher) noexcept {
    return cipher == Cipher::automatic || cipher == Cipher::portable ||
           detail::arch::supported(cipher);
}

bool available(Ghash ghash) noexcept {
    return ghash == Ghash::automatic || ghash == Ghash::portable || ghash == Ghash::portable_mul ||
           detail::arch::supported(ghash);
}

std::string_view name(Cipher cipher) noexcept {
    using enum Cipher;
    switch (cipher) {
    case automatic:
        return "automatic";
    case portable:
        return "portable";
    case x86_ssse3:
        return "x86-ssse3";
    case x86_avx2:
        return "x86-avx2";
    case x86_gfni:
        return "x86-gfni";
    case x86_avx512_vbmi:
        return "x86-avx512-vbmi";
    case arm64_neon:
        return "arm64-neon";
    case arm64_neon_sha3:
        return "arm64-neon-sha3";
    case wasm_simd128:
        return "wasm-simd128";
    }
    return "unknown";
}

std::string_view name(Ghash ghash) noexcept {
    using enum Ghash;
    switch (ghash) {
    case automatic:
        return "automatic";
    case portable:
        return "portable";
    case portable_mul:
        return "portable-mul";
    case x86_pclmul:
        return "x86-pclmul";
    case x86_vpclmul:
        return "x86-vpclmul";
    case arm64_pmull:
        return "arm64-pmull";
    case wasm_simd128:
        return "wasm-simd128";
    }
    return "unknown";
}

std::span<const Cipher> ciphers() noexcept { return detail::arch::ciphers(); }

std::span<const Ghash> ghashes() noexcept { return detail::arch::ghashes(); }

} // namespace mkv::backend
