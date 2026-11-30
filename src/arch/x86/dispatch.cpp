// SPDX-License-Identifier: MIT
// Runtime dispatch for x86-64. Compiled for baseline x86-64 only.
#include "arch/dispatch.hpp"

#include "arch/wide_open.hpp"
#include "arch/x86/kernels.hpp"

#include <cpuid.h>

#include <algorithm>
#include <array>

namespace mkv::detail::arch {
namespace {

using backend::Cipher;
using backend::Ghash;

constexpr std::array cipher_list{Cipher::portable, Cipher::x86_ssse3,
                                 Cipher::x86_avx2, Cipher::x86_avx2_prefix,
                                 Cipher::x86_gfni, Cipher::x86_avx512_vbmi};
constexpr std::array ghash_list{Ghash::portable, Ghash::x86_pclmul, Ghash::x86_vpclmul};

// Batches and plans, with costs in cycles per call: perf on Zen 3+ for
// SSSE3 and AVX2, and llvm-mca's Granite Rapids model for GFNI and AVX-512
// VBMI. Short runs use the AVX2 kernels in the single-block layout, which
// ignore the prefix; a single SSSE3 block costs about 578 cycles on Zen 3+.
constexpr std::array<CtrBatch, 3> ssse3_batches{{{ssse3_prefix_ctr16, 16, 3700}}};
constexpr std::array<CtrBatch, 3> avx2_batches{
    {{ssse3_ctr16, 16, 3460, false}, {avx2_ctr32, 32, 2400, false}}};
constexpr std::array<CtrBatch, 3> avx2_prefix_batches{
    {{avx2_ctr4, 4, 739, false}, {avx2_ctr6, 6, 1042, false}, {avx2_prefix_ctr32, 32, 2146}}};
constexpr std::array<CtrBatch, 3> gfni_batches{
    {{avx2_ctr4, 4, 742, false}, {avx2_ctr6, 6, 1008, false}, {gfni_prefix_ctr32, 32, 2262}}};
constexpr std::array<CtrBatch, 3> vbmi_batches{
    {{avx2_ctr4, 4, 742, false}, {avx2_ctr6, 6, 1008, false}, {vbmi_prefix_ctr64, 64, 1606}}};
constexpr auto ssse3_plan = make_ctr_plan(ssse3_batches, 578);
constexpr auto avx2_plan = make_ctr_plan(avx2_batches, 578);
constexpr auto avx2_prefix_plan = make_ctr_plan(avx2_prefix_batches, 578);
constexpr std::array<CtrBatch, 3> skylake_batches{
    {{avx2_ctr4, 4, 739, false}, {avx2_ctr6, 6, 1042, false}, {skylake_prefix_ctr32, 32, 2050}}};
constexpr auto skylake_plan = make_ctr_plan(skylake_batches, 578);
constexpr auto gfni_plan = make_ctr_plan(gfni_batches, 725);
constexpr auto vbmi_plan = make_ctr_plan(vbmi_batches, 725);

// Final fast open runs shorter than this use single blocks.
constexpr unsigned avx2_min_blocks = 4;
constexpr unsigned vbmi_min_blocks = 3;

constexpr const FastOpen* avx2_prefix_open =
    &wide_open<32, avx2_min_blocks - 1, avx2_wide_keys, prepare_prefix, avx2_wide_ctr32>;
constexpr const FastOpen* skylake_open =
    &wide_open<32, avx2_min_blocks - 1, avx2_wide_keys, prepare_prefix, skylake_wide_ctr32>;
constexpr const FastOpen* gfni_open =
    &wide_open<32, avx2_min_blocks - 1, gfni_wide_keys, prepare_prefix, gfni_wide_ctr32>;
constexpr const FastOpen* vbmi_open =
    &wide_open<64, vbmi_min_blocks - 1, gfni_wide_keys, prepare_prefix, vbmi_wide_ctr64>;

// Whether this is an Intel family 6 CPU with one of the given models. CPUID
// traps to the hypervisor in virtual machines, costing microseconds, so the
// callers below run it once per process.
bool intel_model(std::span<const unsigned> models) noexcept {
    unsigned eax, ebx, ecx, edx;
    if (!__get_cpuid(0, &eax, &ebx, &ecx, &edx))
        return false;
    // "GenuineIntel"
    if (ebx != 0x756e6547 || edx != 0x49656e69 || ecx != 0x6c65746e)
        return false;
    __get_cpuid(1, &eax, &ebx, &ecx, &edx);
    const unsigned family = (eax >> 8) & 15;
    const unsigned model = ((eax >> 4) & 15) | ((eax >> 12) & 0xf0);
    return family == 6 && std::ranges::find(models, model) != models.end();
}

// Intel CPUs that lower their clock when running 512-bit vector code, from
// the zmm_exclusion_list in Linux's arch/x86/kernel/cpu/intel.c: Skylake-X
// (with Cascade Lake and Cooper Lake), Ice Lake and Tiger Lake. Linux allows
// Rocket Lake, Sapphire Rapids and later, and AMD Zen 4 and later.
bool avoids_512_bit_vectors() noexcept {
    constexpr unsigned models[] = {0x55, 0x6a, 0x6c, 0x7d, 0x7e, 0x9d, 0x8c, 0x8d};
    static const bool result = intel_model(models);
    return result;
}

// Intel cores derived from Skylake, which run byte shuffles on one port:
// Skylake, Kaby Lake, Coffee Lake, Whiskey Lake, Comet Lake and Skylake-SP
// with Cascade Lake and Cooper Lake. Their AVX2 prefix kernels interleave
// two words per round-pair group. Haswell and Broadwell also have one
// shuffle port but are not measured.
bool skylake_core() noexcept {
    constexpr unsigned models[] = {0x4e, 0x5e, 0x55, 0x8e, 0x9e, 0xa5, 0xa6};
    static const bool result = intel_model(models);
    return result;
}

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

// AVX-512 VBMI is 1.8 times faster than the AVX2 prefix cipher on Granite
// Rapids. Like Linux, skip 512-bit code on CPUs where it lowers the clock.
// GFNI without AVX-512 was only 6% faster than AVX2 prefix there, too little
// to select it without measurements on the CPUs that have it.
Cipher best_cipher() noexcept {
    if (supported(Cipher::x86_avx512_vbmi) && !avoids_512_bit_vectors())
        return Cipher::x86_avx512_vbmi;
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
    expand(key, state.keys.data(), supported(Cipher::x86_avx2) ? avx2_twice : ssse3_twice);
    fold_box_constant(state.keys.data());
    auto& engine = state.engine;
    engine.block = ssse3_block;
    engine.prefix = prepare_prefix;
    switch (state.cipher) {
    case Cipher::x86_avx2:
        // The uncached kernels, for comparison with the prefix variants.
        engine.prefix = nullptr;
        engine.batches = avx2_batches;
        engine.plan = &avx2_plan;
        break;
    case Cipher::x86_avx2_prefix:
        engine.prefixes = avx2_prepare_prefixes;
        if (skylake_core()) {
            engine.batches = skylake_batches;
            engine.plan = &skylake_plan;
            engine.fast_open = skylake_open;
            engine.lanes = &wide_lanes<32, avx2_wide_keys, skylake_lanes_ctr32>;
        } else {
            engine.batches = avx2_prefix_batches;
            engine.plan = &avx2_prefix_plan;
            engine.fast_open = avx2_prefix_open;
            engine.lanes = &wide_lanes<32, avx2_wide_keys, avx2_lanes_ctr32>;
        }
        break;
    case Cipher::x86_gfni:
        engine.batches = gfni_batches;
        engine.plan = &gfni_plan;
        engine.fast_open = gfni_open;
        engine.prefixes = avx2_prepare_prefixes;
        engine.lanes = &wide_lanes<32, gfni_wide_keys, gfni_lanes_ctr32>;
        break;
    case Cipher::x86_avx512_vbmi:
        engine.batches = vbmi_batches;
        engine.plan = &vbmi_plan;
        engine.fast_open = vbmi_open;
        engine.prefixes = avx2_prepare_prefixes;
        engine.lanes = &wide_lanes<64, gfni_wide_keys, vbmi_lanes_ctr64>;
        break;
    default:
        engine.batches = ssse3_batches;
        engine.plan = &ssse3_plan;
        break;
    }
}

void setup_ghash(GcmState& state) noexcept {
    state.ghash = state.ghash_backend == Ghash::x86_vpclmul ? vpclmul_hash : pclmul_hash;
    pclmul_powers(state.powers.data());
}

} // namespace mkv::detail::arch
