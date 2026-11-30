// SPDX-License-Identifier: MIT
// Runtime dispatch for AArch64. Compiled for baseline Armv8-A only.
#include "arch/dispatch.hpp"

#include "arch/arm64/kernels.hpp"
#include "arch/wide_open.hpp"

#include <array>

#if defined(__linux__)
#include <sys/auxv.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#elif defined(_WIN32)
#include <windows.h>
#endif

namespace mkv::detail::arch {
namespace {

using backend::Cipher;
using backend::Ghash;

constexpr std::array cipher_list{Cipher::portable, Cipher::arm64_neon, Cipher::arm64_neon_sha3};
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

bool has_sha3() noexcept {
    static const bool sha3 = [] {
#if defined(__linux__)
        // HWCAP_SHA3 from the Linux AArch64 <asm/hwcap.h>.
        constexpr unsigned long sha3 = 1ul << 17;
        return (getauxval(AT_HWCAP) & sha3) != 0;
#elif defined(__APPLE__)
        int value = 0;
        std::size_t size = sizeof(value);
        return sysctlbyname("hw.optional.armv8_2_sha3", &value, &size, nullptr, 0) == 0 &&
               value != 0;
#elif defined(_WIN32) && defined(PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE)
        return IsProcessorFeaturePresent(PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE) != 0;
#else
        return false;
#endif
    }();
    return sha3;
}

// Batches and plans, with costs in cycles per call measured with
// simpleperf. Without EOR3, the batches are 3, 4 and 16 blocks, with costs
// from a Cortex-A76; GCC 16 spills the 4-block kernel, which then costs
// almost as much as the 16-block batch. With EOR3, they are 3, 6 and 16
// blocks, with costs from a Cortex-A720; the Cortex-X4 is within 5% of
// them. The Cortex-X925 runs the batches far faster relative to a single
// block (6 blocks for 1.3 and 16 for 1.5 single blocks); of the batch
// choices, 3, 6 and 16 keep the plan within 4% of each core's best plan on
// runs up to 40 blocks. GCC 16 spills the 6-block kernel, which then costs
// more than the 16-block batch, so its plan leaves it out.
#if defined(__clang__)
constexpr std::array<CtrBatch, 3> armv8_batches{{{armv8::neon_ctr3, 3, 1191, false},
                                                 {armv8::neon_ctr4, 4, 1518, false},
                                                 {armv8::neon_prefix_ctr16, 16, 3114}}};
constexpr std::array<CtrBatch, 3> sha3_batches{{{sha3::neon_ctr3, 3, 1037, false},
                                                {sha3::neon_ctr6, 6, 2013, false},
                                                {sha3::neon_prefix_ctr16, 16, 2545}}};
constexpr auto armv8_plan = make_ctr_plan(armv8_batches, 931);
constexpr auto sha3_plan = make_ctr_plan(sha3_batches, 797);
#else
constexpr std::array<CtrBatch, 3> armv8_batches{{{armv8::neon_ctr3, 3, 1077, false},
                                                 {armv8::neon_ctr4, 4, 2723, false},
                                                 {armv8::neon_prefix_ctr16, 16, 2976}}};
constexpr std::array<CtrBatch, 3> sha3_batches{{{sha3::neon_ctr3, 3, 1003, false},
                                                {sha3::neon_ctr6, 6, 3268, false},
                                                {sha3::neon_prefix_ctr16, 16, 2706}}};
constexpr auto armv8_plan = make_ctr_plan(armv8_batches, 872);
constexpr auto sha3_plan = make_ctr_plan(sha3_batches, 765);
#endif

// Final fast open runs shorter than this use single blocks.
constexpr unsigned neon_min_blocks = 4;

// The engine for one instruction set's kernels (armv8::Kernels or
// sha3::Kernels).
template <class K>
void setup_neon(GcmState& state, const Key256& key, const std::array<CtrBatch, 3>& batches,
                const CtrPlan& plan) noexcept {
    expand(key, state.keys.data(), K::twice);
    fold_box_constant(state.keys.data());
    auto& engine = state.engine;
    engine.block = K::block;
    engine.prefix = K::prepare_prefix;
    engine.batches = batches;
    engine.plan = &plan;
    engine.fast_open =
        &wide_open<16, neon_min_blocks - 1, K::wide_keys, K::prepare_prefix, K::wide_ctr16>;
    engine.prefixes = K::prepare_prefixes;
    engine.lanes = &wide_lanes<16, K::wide_keys, K::lanes_ctr16>;
}

} // namespace

std::span<const Cipher> ciphers() noexcept { return cipher_list; }

std::span<const Ghash> ghashes() noexcept { return ghash_list; }

bool supported(Cipher cipher) noexcept {
    return cipher == Cipher::arm64_neon || (cipher == Cipher::arm64_neon_sha3 && has_sha3());
}

bool supported(Ghash ghash) noexcept { return ghash == Ghash::arm64_pmull && has_pmull(); }

Cipher best_cipher() noexcept { return has_sha3() ? Cipher::arm64_neon_sha3 : Cipher::arm64_neon; }

Ghash best_ghash() noexcept {
    return supported(Ghash::arm64_pmull) ? Ghash::arm64_pmull : Ghash::portable;
}

void setup_cipher(GcmState& state, const Key256& key) noexcept {
    if (state.cipher == Cipher::arm64_neon_sha3)
        setup_neon<sha3::Kernels>(state, key, sha3_batches, sha3_plan);
    else
        setup_neon<armv8::Kernels>(state, key, armv8_batches, armv8_plan);
}

void setup_ghash(GcmState& state) noexcept {
    state.ghash = pmull_hash;
    pmull_powers(state.powers.data());
}

} // namespace mkv::detail::arch
