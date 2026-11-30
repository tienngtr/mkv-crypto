// SPDX-License-Identifier: MIT
#include "arch/dispatch.hpp"

#include <mkv/backend.hpp>

namespace mkv::backend {

bool available(Cipher cipher) noexcept {
    return cipher == Cipher::automatic || cipher == Cipher::portable ||
           detail::arch::supported(cipher);
}

bool available(Ghash ghash) noexcept {
    return ghash == Ghash::automatic || ghash == Ghash::portable || detail::arch::supported(ghash);
}

std::string_view name(Cipher cipher) noexcept {
    switch (cipher) {
    case Cipher::automatic:
        return "automatic";
    case Cipher::portable:
        return "portable";
    case Cipher::x86_ssse3:
        return "x86-ssse3";
    case Cipher::x86_avx2:
        return "x86-avx2";
    case Cipher::x86_avx2_prefix:
        return "x86-avx2-prefix";
    case Cipher::x86_gfni:
        return "x86-gfni";
    case Cipher::x86_avx512_vbmi:
        return "x86-avx512-vbmi";
    case Cipher::arm64_neon:
        return "arm64-neon";
    case Cipher::arm64_neon_sha3:
        return "arm64-neon-sha3";
    }
    return "unknown";
}

std::string_view name(Ghash ghash) noexcept {
    switch (ghash) {
    case Ghash::automatic:
        return "automatic";
    case Ghash::portable:
        return "portable";
    case Ghash::x86_pclmul:
        return "x86-pclmul";
    case Ghash::x86_vpclmul:
        return "x86-vpclmul";
    case Ghash::arm64_pmull:
        return "arm64-pmull";
    }
    return "unknown";
}

std::span<const Cipher> ciphers() noexcept { return detail::arch::ciphers(); }

std::span<const Ghash> ghashes() noexcept { return detail::arch::ghashes(); }

} // namespace mkv::backend
