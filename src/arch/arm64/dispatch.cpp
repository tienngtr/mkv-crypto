// SPDX-License-Identifier: MIT
// Runtime dispatch for AArch64. Compiled for baseline Armv8-A only.
#include "arch/dispatch.hpp"
#include "arch/arm64/kernels.hpp"
#include "arch/wide_open.hpp"

#include <array>

#if defined(__linux__)
#include <sys/auxv.h>
#elif defined(_WIN32)
#include <windows.h>
#endif

namespace mkv::detail::arch {
namespace {
using backend::Cipher;
using backend::Ghash;

constexpr std::array cipher_list{Cipher::portable, Cipher::arm64_neon};
constexpr std::array ghash_list{Ghash::portable, Ghash::arm64_pmull};

bool has_pmull() noexcept {
#if defined(__linux__)
    // HWCAP_PMULL from the Linux AArch64 <asm/hwcap.h>.
    constexpr unsigned long pmull = 1ul << 4;
    return (getauxval(AT_HWCAP) & pmull) != 0;
#elif defined(__APPLE__)
    return true; // Every Apple AArch64 processor has it.
#elif defined(_WIN32)
    return IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE) != 0;
#elif defined(__ARM_FEATURE_AES)
    return true;
#else
    return false;
#endif
}

// On a Cortex-A76 a single NEON block costs about 1,000 cycles and a 16-block
// batch about 3,400, so runs from four blocks up use the batch.
constexpr unsigned neon_min_blocks = 4;
constexpr const FastOpen* neon_open =
    &wide_open<16, neon_min_blocks - 1, neon_wide_keys, neon_prepare_prefix, neon_wide_ctr16>;
} // namespace

std::span<const Cipher> ciphers() noexcept { return cipher_list; }
std::span<const Ghash> ghashes() noexcept { return ghash_list; }

bool supported(Cipher cipher) noexcept { return cipher == Cipher::arm64_neon; }

bool supported(Ghash ghash) noexcept { return ghash == Ghash::arm64_pmull && has_pmull(); }

Cipher best_cipher() noexcept { return Cipher::arm64_neon; }

Ghash best_ghash() noexcept {
    return supported(Ghash::arm64_pmull) ? Ghash::arm64_pmull : Ghash::portable;
}

void setup_cipher(GcmState& state, const Key256& key) noexcept {
    expand(key, state.keys.data(), neon_twice);
    fold_box_constant(state.keys.data());
    auto& engine = state.engine;
    engine.block = neon_block;
    engine.prefix = neon_prepare_prefix;
    engine.batches[0] = {neon_prefix_ctr16, 16};
    engine.min_batch_blocks = neon_min_blocks;
    engine.fast_open = neon_open;
    engine.lanes = &wide_lanes<16, neon_wide_keys, neon_lanes_ctr16>;
}

void setup_ghash(GcmState& state) noexcept {
    state.ghash = pmull_hash;
    pmull_powers(state.powers.data());
}
} // namespace mkv::detail::arch
