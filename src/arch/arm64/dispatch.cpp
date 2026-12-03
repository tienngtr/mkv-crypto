// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Runtime dispatch for AArch64. Compiled for baseline Armv8-A only.
#include "arch/dispatch.hpp"

#include "arch/arm64/kernels.hpp"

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
constexpr std::array ghash_list{Ghash::portable, Ghash::portable_mul, Ghash::arm64_pmull};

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
constexpr CtrBatches armv8_batches{
    {{.run = armv8::neon_ctr3, .width = 3, .cost = 1191, .uses_prefix = false},
     {.run = armv8::neon_ctr4, .width = 4, .cost = 1518, .uses_prefix = false},
     {.run = armv8::neon_prefix_ctr16, .width = 16, .cost = 3114}}
};

constexpr CtrBatches sha3_batches{
    {{.run = sha3::neon_ctr3, .width = 3, .cost = 1037, .uses_prefix = false},
     {.run = sha3::neon_ctr6, .width = 6, .cost = 2013, .uses_prefix = false},
     {.run = sha3::neon_prefix_ctr16, .width = 16, .cost = 2545}}
};

constexpr auto armv8_plan = make_ctr_plan(armv8_batches, 931);
constexpr auto sha3_plan = make_ctr_plan(sha3_batches, 797);
#else
constexpr CtrBatches armv8_batches{
    {{.run = armv8::neon_ctr3, .width = 3, .cost = 1077, .uses_prefix = false},
     {.run = armv8::neon_ctr4, .width = 4, .cost = 2723, .uses_prefix = false},
     {.run = armv8::neon_prefix_ctr16, .width = 16, .cost = 2976}}
};

constexpr CtrBatches sha3_batches{
    {{.run = sha3::neon_ctr3, .width = 3, .cost = 1003, .uses_prefix = false},
     {.run = sha3::neon_ctr6, .width = 6, .cost = 3268, .uses_prefix = false},
     {.run = sha3::neon_prefix_ctr16, .width = 16, .cost = 2706}}
};

constexpr auto armv8_plan = make_ctr_plan(armv8_batches, 872);
constexpr auto sha3_plan = make_ctr_plan(sha3_batches, 765);
#endif

// The engine of one instruction set's kernels (armv8::Kernels or
// sha3::Kernels). Final fast open runs of up to three blocks use single
// blocks.
template <class K>
constexpr WideBatch neon_wide{
    .width = 16, .batch_tail_blocks = 3, .wide_keys = K::wide_keys, .run = K::wide_ctr16
};

template <class K>
constexpr LaneBatch neon_lanes{.width = 16, .wide_keys = K::wide_keys, .run = K::lanes_ctr16};

template <class K>
constexpr CipherEngine neon_engine(const CtrBatches& batches, const CtrPlan& plan) {
    return {
        .block = K::block,
        .batches = batches,
        .plan = &plan,
        .prefix = K::prepare_prefix,
        .prefixes = K::prepare_prefixes,
        .wide = &neon_wide<K>,
        .lanes = &neon_lanes<K>,
        .fast_open = true,
    };
}

constexpr auto armv8_engine = neon_engine<armv8::Kernels>(armv8_batches, armv8_plan);
constexpr auto sha3_engine = neon_engine<sha3::Kernels>(sha3_batches, sha3_plan);

} // namespace

std::span<const Cipher> ciphers() noexcept { return cipher_list; }

std::span<const Ghash> ghashes() noexcept { return ghash_list; }

bool supported(Cipher cipher) noexcept {
    return cipher == Cipher::arm64_neon || (cipher == Cipher::arm64_neon_sha3 && has_sha3());
}

bool supported(Ghash ghash) noexcept { return ghash == Ghash::arm64_pmull && has_pmull(); }

Cipher best_cipher() noexcept { return has_sha3() ? Cipher::arm64_neon_sha3 : Cipher::arm64_neon; }

Ghash best_ghash() noexcept {
    return supported(Ghash::arm64_pmull) ? Ghash::arm64_pmull : fallback_ghash;
}

void setup_cipher(Cipher id, std::span<const Byte, 32> key, CipherState& cipher) noexcept {
    const bool eor3 = id == Cipher::arm64_neon_sha3;
    expand(key, cipher.keys, eor3 ? sha3::neon_double_round : armv8::neon_double_round);
    fold_sbox_constant(cipher.keys);
    cipher.engine = eor3 ? sha3_engine : armv8_engine;
}

BlockBatches block_batches(Cipher id) noexcept {
    if (id == Cipher::arm64_neon_sha3)
        return {sha3::neon_blocks16, sha3::neon_inverse_blocks16};
    return {armv8::neon_blocks16, armv8::neon_inverse_blocks16};
}

GhashFunction setup_ghash(Ghash, GhashPowers& powers) noexcept {
    pmull_powers(powers.data());
    return pmull_hash;
}

} // namespace mkv::detail::arch
