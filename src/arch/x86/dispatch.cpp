// SPDX-License-Identifier: MIT
// Runtime dispatch for x86-64. Compiled for baseline x86-64 only.
#include "arch/dispatch.hpp"
#include "arch/x86/gcm.hpp"
#include "arch/x86/kernels.hpp"
#include "gcm/state.hpp"

#include <array>

namespace mkv::detail::arch {
namespace {
using backend::Cipher;
using backend::Ghash;

constexpr std::array cipher_list{Cipher::portable, Cipher::x86_ssse3,
                                 Cipher::x86_avx2, Cipher::x86_avx2_prefix,
                                 Cipher::x86_gfni, Cipher::x86_avx512_vbmi};
constexpr std::array ghash_list{Ghash::portable, Ghash::x86_pclmul, Ghash::x86_vpclmul};
} // namespace

std::span<const Cipher> ciphers() noexcept { return cipher_list; }
std::span<const Ghash> ghashes() noexcept { return ghash_list; }

bool supported(Cipher cipher) noexcept {
    switch (cipher) {
    case Cipher::x86_ssse3:
        return __builtin_cpu_supports("ssse3");
    case Cipher::x86_avx2:
    case Cipher::x86_avx2_prefix:
        return __builtin_cpu_supports("avx2") && supported(Cipher::x86_ssse3);
    case Cipher::x86_gfni:
        return supported(Cipher::x86_avx2) && __builtin_cpu_supports("gfni");
    case Cipher::x86_avx512_vbmi:
        return supported(Cipher::x86_gfni) && __builtin_cpu_supports("avx512f") &&
               __builtin_cpu_supports("avx512bw") && __builtin_cpu_supports("avx512vbmi");
    default:
        return false;
    }
}

bool supported(Ghash ghash) noexcept {
    switch (ghash) {
    case Ghash::x86_pclmul:
        return __builtin_cpu_supports("pclmul") && __builtin_cpu_supports("ssse3");
    case Ghash::x86_vpclmul:
        return supported(Ghash::x86_pclmul) && __builtin_cpu_supports("avx2") &&
               __builtin_cpu_supports("vpclmulqdq");
    default:
        return false;
    }
}

// GFNI and AVX-512 VBMI still need real-hardware measurements before they
// are selected automatically.
Cipher best_cipher() noexcept {
    return supported(Cipher::x86_avx2_prefix) ? Cipher::x86_avx2_prefix
           : supported(Cipher::x86_ssse3)     ? Cipher::x86_ssse3
                                              : Cipher::portable;
}

Ghash best_ghash() noexcept {
    return supported(Ghash::x86_vpclmul)  ? Ghash::x86_vpclmul
           : supported(Ghash::x86_pclmul) ? Ghash::x86_pclmul
                                          : Ghash::portable;
}

void setup_cipher(GcmState& state, const Key256& key) noexcept {
    // Every x86 cipher uses the SSSE3 single-block path with folded keys.
    expand(key, state.keys.data(), ssse3_twice);
    fold_box_constant(state.keys.data());
    state.block = ssse3_block;
    state.ctr = x86::gcm_ctr;
    if (state.cipher == Cipher::x86_avx2_prefix)
        state.open = x86::gcm_open_avx2_prefix;
}

void setup_ghash(GcmState& state) noexcept {
    state.ghash = state.ghash_backend == Ghash::x86_vpclmul ? vpclmul_hash : pclmul_hash;
    pclmul_powers(state.powers.data());
}
} // namespace mkv::detail::arch
