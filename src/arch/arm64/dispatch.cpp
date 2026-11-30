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

// The kernels of one instruction set.
template <auto Twice, auto Block1, auto Prefix, auto Prefixes, auto First, unsigned FirstWidth,
          auto Second, unsigned SecondWidth, auto PrefixCtr16, auto WideKeys, auto WideCtr16,
          auto LanesCtr16>
struct NeonKernels {
    static constexpr auto twice = Twice, block = Block1, prefix = Prefix, prefixes = Prefixes;
    // The two single-block-layout batches.
    static constexpr auto first = First, second = Second;
    static constexpr unsigned first_width = FirstWidth, second_width = SecondWidth;
    static constexpr auto prefix_ctr16 = PrefixCtr16;
    static constexpr auto wide_keys = WideKeys, wide_ctr16 = WideCtr16, lanes_ctr16 = LanesCtr16;
};

#define MKV_NEON_KERNELS(isa, first, first_width, second, second_width)                            \
    NeonKernels<isa::neon_twice, isa::neon_block, isa::neon_prepare_prefix,                        \
                isa::neon_prepare_prefixes, isa::first, first_width, isa::second, second_width,    \
                isa::neon_prefix_ctr16, isa::neon_wide_keys, isa::neon_wide_ctr16,                 \
                isa::neon_lanes_ctr16>
using Armv8 = MKV_NEON_KERNELS(armv8, neon_ctr3, 3, neon_ctr4, 4);
using Sha3 = MKV_NEON_KERNELS(sha3, neon_ctr3, 3, neon_ctr6, 6);
#undef MKV_NEON_KERNELS

// Costs in cycles per call of a single block and of the three batches,
// measured with simpleperf. Without EOR3, the batches are 3, 4 and 16
// blocks, with costs from a Cortex-A76. GCC 16 spills the 4-block kernel,
// which then costs almost as much as the 16-block batch.
struct Costs {
    unsigned block, first, second, wide;
};
#if defined(__clang__)
constexpr Costs armv8_costs{931, 1191, 1518, 3114};
#else
constexpr Costs armv8_costs{872, 1077, 2723, 2976};
#endif
// With EOR3, the batches are 3, 6 and 16 blocks, with costs from a
// Cortex-A720; the Cortex-X4 is within 5% of them. The Cortex-X925 runs the
// batches far faster relative to a single block (6 blocks for 1.3 and 16
// for 1.5 single blocks); of the batch choices, 3, 6 and 16 keep the plan
// within 4% of each core's best plan on runs up to 40 blocks. GCC 16 spills
// the 6-block kernel, which then costs more than the 16-block batch, so its
// plan leaves it out.
#if defined(__clang__)
constexpr Costs sha3_costs{797, 1037, 2013, 2545};
#else
constexpr Costs sha3_costs{765, 1003, 3268, 2706};
#endif

template <class K, const Costs& C> struct NeonEngine {
    static constexpr std::array<CtrBatch, 3> batches{{{K::first, K::first_width, C.first, false},
                                                      {K::second, K::second_width, C.second, false},
                                                      {K::prefix_ctr16, 16, C.wide}}};
    static constexpr auto plan = make_ctr_plan(batches, C.block);
    // Final fast open runs shorter than this use single blocks.
    static constexpr unsigned min_blocks = 4;
    static constexpr const FastOpen* open =
        &wide_open<16, min_blocks - 1, K::wide_keys, K::prefix, K::wide_ctr16>;

    static void setup(GcmState& state, const Key256& key) noexcept {
        expand(key, state.keys.data(), K::twice);
        fold_box_constant(state.keys.data());
        auto& engine = state.engine;
        engine.block = K::block;
        engine.prefix = K::prefix;
        engine.batches = batches;
        engine.plan = &plan;
        engine.fast_open = open;
        engine.prefixes = K::prefixes;
        engine.lanes = &wide_lanes<16, K::wide_keys, K::lanes_ctr16>;
    }
};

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
        NeonEngine<Sha3, sha3_costs>::setup(state, key);
    else
        NeonEngine<Armv8, armv8_costs>::setup(state, key);
}

void setup_ghash(GcmState& state) noexcept {
    state.ghash = pmull_hash;
    pmull_powers(state.powers.data());
}

} // namespace mkv::detail::arch
