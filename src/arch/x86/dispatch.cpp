// SPDX-License-Identifier: MIT
// Runtime dispatch for x86-64. Compiled for baseline x86-64 only.
#include "arch/dispatch.hpp"

#include "arch/x86/kernels.hpp"

#include <algorithm>
#include <array>
#include <cstdint>

#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif

namespace mkv::detail::arch {
namespace {

using backend::Cipher;
using backend::Ghash;

constexpr std::array cipher_list{Cipher::portable, Cipher::x86_ssse3, Cipher::x86_avx2,
                                 Cipher::x86_gfni, Cipher::x86_avx512_vbmi};
constexpr std::array ghash_list{Ghash::portable, Ghash::portable_mul, Ghash::x86_pclmul,
                                Ghash::x86_vpclmul};

// Batches and plans, with costs in cycles per call: perf on Zen 3+ for
// SSSE3 and AVX2, and llvm-mca's Granite Rapids model for GFNI and AVX-512
// VBMI. Short runs use the AVX2 kernels in the single-block layout, which
// ignore the prefix; a single SSSE3 block costs about 578 cycles on Zen 3+.
constexpr CtrBatches ssse3_batches{{{.run = ssse3_prefix_ctr16, .width = 16, .cost = 2940}}};
constexpr CtrBatches avx2_batches{
    {{.run = avx2_ctr4, .width = 4, .cost = 739, .uses_prefix = false},
     {.run = avx2_ctr6, .width = 6, .cost = 1042, .uses_prefix = false},
     {.run = avx2_prefix_ctr32, .width = 32, .cost = 2146}}};
constexpr CtrBatches skylake_batches{
    {{.run = avx2_ctr4, .width = 4, .cost = 739, .uses_prefix = false},
     {.run = avx2_ctr6, .width = 6, .cost = 1042, .uses_prefix = false},
     {.run = skylake_prefix_ctr32, .width = 32, .cost = 2050}}};
constexpr CtrBatches gfni_batches{
    {{.run = avx2_ctr4, .width = 4, .cost = 742, .uses_prefix = false},
     {.run = avx2_ctr6, .width = 6, .cost = 1008, .uses_prefix = false},
     {.run = gfni_prefix_ctr32, .width = 32, .cost = 2262}}};
constexpr CtrBatches vbmi_batches{
    {{.run = avx2_ctr4, .width = 4, .cost = 742, .uses_prefix = false},
     {.run = avx2_ctr6, .width = 6, .cost = 1008, .uses_prefix = false},
     {.run = vbmi_prefix_ctr64, .width = 64, .cost = 1606}}};
constexpr auto ssse3_plan = make_ctr_plan(ssse3_batches, 578);
constexpr auto avx2_plan = make_ctr_plan(avx2_batches, 578);
constexpr auto skylake_plan = make_ctr_plan(skylake_batches, 578);
constexpr auto gfni_plan = make_ctr_plan(gfni_batches, 725);
constexpr auto vbmi_plan = make_ctr_plan(vbmi_batches, 725);

// Wide-key batches and lane batches for several packets. Final fast open
// runs of up to batch_tail_blocks blocks use single blocks. SSSE3 keeps a
// separate E(J0) block for opening: its batch costs five single blocks, so
// taking E(J0) from it would make rejecting forgeries of over 512 bytes
// three times slower.
constexpr WideBatch ssse3_wide{
    .width = 16, .batch_tail_blocks = 4, .wide_keys = ssse3_wide_keys, .run = ssse3_wide_ctr16};
constexpr WideBatch avx2_wide{
    .width = 32, .batch_tail_blocks = 3, .wide_keys = avx2_wide_keys, .run = avx2_wide_ctr32};
constexpr WideBatch skylake_wide{
    .width = 32, .batch_tail_blocks = 3, .wide_keys = avx2_wide_keys, .run = skylake_wide_ctr32};
constexpr WideBatch gfni_wide{
    .width = 32, .batch_tail_blocks = 3, .wide_keys = gfni_wide_keys, .run = gfni_wide_ctr32};
constexpr WideBatch vbmi_wide{
    .width = 64, .batch_tail_blocks = 2, .wide_keys = gfni_wide_keys, .run = vbmi_wide_ctr64};
constexpr LaneBatch ssse3_lanes{
    .width = 16, .wide_keys = ssse3_wide_keys, .run = ssse3_lanes_ctr16};
constexpr LaneBatch avx2_lanes{.width = 32, .wide_keys = avx2_wide_keys, .run = avx2_lanes_ctr32};
constexpr LaneBatch skylake_lanes{
    .width = 32, .wide_keys = avx2_wide_keys, .run = skylake_lanes_ctr32};
constexpr LaneBatch gfni_lanes{.width = 32, .wide_keys = gfni_wide_keys, .run = gfni_lanes_ctr32};
constexpr LaneBatch vbmi_lanes{.width = 64, .wide_keys = gfni_wide_keys, .run = vbmi_lanes_ctr64};

// The engines. Every x86 cipher uses the SSSE3 single-block path.
constexpr CipherEngine ssse3_engine{.block = ssse3_block,
                                    .batches = ssse3_batches,
                                    .plan = &ssse3_plan,
                                    .prefix = prepare_prefix,
                                    .wide = &ssse3_wide,
                                    .lanes = &ssse3_lanes};
constexpr CipherEngine avx2_engine{.block = ssse3_block,
                                   .batches = avx2_batches,
                                   .plan = &avx2_plan,
                                   .prefix = prepare_prefix,
                                   .prefixes = avx2_prepare_prefixes,
                                   .wide = &avx2_wide,
                                   .lanes = &avx2_lanes,
                                   .fast_open = true};
constexpr CipherEngine skylake_engine{.block = ssse3_block,
                                      .batches = skylake_batches,
                                      .plan = &skylake_plan,
                                      .prefix = prepare_prefix,
                                      .prefixes = avx2_prepare_prefixes,
                                      .wide = &skylake_wide,
                                      .lanes = &skylake_lanes,
                                      .fast_open = true};
constexpr CipherEngine gfni_engine{.block = ssse3_block,
                                   .batches = gfni_batches,
                                   .plan = &gfni_plan,
                                   .prefix = prepare_prefix,
                                   .prefixes = avx2_prepare_prefixes,
                                   .wide = &gfni_wide,
                                   .lanes = &gfni_lanes,
                                   .fast_open = true};
constexpr CipherEngine vbmi_engine{.block = ssse3_block,
                                   .batches = vbmi_batches,
                                   .plan = &vbmi_plan,
                                   .prefix = prepare_prefix,
                                   .prefixes = avx2_prepare_prefixes,
                                   .wide = &vbmi_wide,
                                   .lanes = &vbmi_lanes,
                                   .fast_open = true};

#if defined(_MSC_VER)
// MSVC and clang-cl have no __builtin_cpu_supports or <cpuid.h>. Like
// libgcc, the AVX and AVX-512 features count only if the operating system
// saves their registers (XCR0).
bool get_cpuid(unsigned leaf, unsigned* eax, unsigned* ebx, unsigned* ecx, unsigned* edx) noexcept {
    int regs[4];
    __cpuid(regs, 0);
    if (leaf > static_cast<unsigned>(regs[0]))
        return false;
    __cpuidex(regs, static_cast<int>(leaf), 0);
    *eax = static_cast<unsigned>(regs[0]);
    *ebx = static_cast<unsigned>(regs[1]);
    *ecx = static_cast<unsigned>(regs[2]);
    *edx = static_cast<unsigned>(regs[3]);
    return true;
}

std::uint64_t xcr0() noexcept {
#if defined(__clang__)
    // Clang's _xgetbv requires the xsave target feature in the caller.
    std::uint32_t low, high;
    __asm__("xgetbv" : "=a"(low), "=d"(high) : "c"(0));
    return low | (std::uint64_t{high} << 32);
#else
    return _xgetbv(0);
#endif
}

struct CpuFeatures {
    bool ssse3 = false, pclmul = false, avx2 = false, gfni = false, vpclmulqdq = false,
         avx512f = false, avx512bw = false, avx512vbmi = false;
};

CpuFeatures detect_features() noexcept {
    CpuFeatures features;
    unsigned eax, ebx, ecx, edx;
    if (!get_cpuid(1, &eax, &ebx, &ecx, &edx))
        return features;
    features.ssse3 = (ecx >> 9) & 1;
    features.pclmul = (ecx >> 1) & 1;
    const bool osxsave = (ecx >> 27) & 1, avx = (ecx >> 28) & 1;
    const std::uint64_t xcr = osxsave ? xcr0() : 0;
    const bool avx_state = avx && (xcr & 0x06) == 0x06;
    const bool avx512_state = avx_state && (xcr & 0xe6) == 0xe6;
    if (!get_cpuid(7, &eax, &ebx, &ecx, &edx))
        return features;
    features.avx2 = avx_state && ((ebx >> 5) & 1);
    features.gfni = (ecx >> 8) & 1;
    features.vpclmulqdq = avx_state && ((ecx >> 10) & 1);
    features.avx512f = avx512_state && ((ebx >> 16) & 1);
    features.avx512bw = avx512_state && ((ebx >> 30) & 1);
    features.avx512vbmi = avx512_state && ((ecx >> 1) & 1);
    return features;
}

// CPUID can trap to a hypervisor, so it runs once per process.
const CpuFeatures& cpu_features() noexcept {
    static const CpuFeatures features = detect_features();
    return features;
}

#define MKV_CPU_SUPPORTS(feature) (cpu_features().feature)
#else
#define MKV_CPU_SUPPORTS(feature) __builtin_cpu_supports(#feature)

bool get_cpuid(unsigned leaf, unsigned* eax, unsigned* ebx, unsigned* ecx, unsigned* edx) noexcept {
    return __get_cpuid(leaf, eax, ebx, ecx, edx);
}
#endif

// Whether this is an Intel family 6 CPU with one of the given models. CPUID
// traps to the hypervisor in virtual machines, costing microseconds, so the
// callers below run it once per process.
bool intel_model(std::span<const unsigned> models) noexcept {
    unsigned eax, ebx, ecx, edx;
    if (!get_cpuid(0, &eax, &ebx, &ecx, &edx))
        return false;
    // "GenuineIntel"
    if (ebx != 0x756e6547 || edx != 0x49656e69 || ecx != 0x6c65746e)
        return false;
    get_cpuid(1, &eax, &ebx, &ecx, &edx);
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
        return MKV_CPU_SUPPORTS(ssse3);
    case Cipher::x86_avx2:
        return MKV_CPU_SUPPORTS(avx2) && supported(Cipher::x86_ssse3);
    case Cipher::x86_gfni:
        return supported(Cipher::x86_avx2) && MKV_CPU_SUPPORTS(gfni);
    case Cipher::x86_avx512_vbmi:
        return supported(Cipher::x86_gfni) && MKV_CPU_SUPPORTS(avx512f) &&
               MKV_CPU_SUPPORTS(avx512bw) && MKV_CPU_SUPPORTS(avx512vbmi);
    default:
        return false;
    }
}

bool supported(Ghash ghash) noexcept {
    switch (ghash) {
    case Ghash::x86_pclmul:
        return MKV_CPU_SUPPORTS(pclmul) && MKV_CPU_SUPPORTS(ssse3);
    case Ghash::x86_vpclmul:
        return supported(Ghash::x86_pclmul) && MKV_CPU_SUPPORTS(avx2) &&
               MKV_CPU_SUPPORTS(vpclmulqdq);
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
    return supported(Cipher::x86_avx2)    ? Cipher::x86_avx2
           : supported(Cipher::x86_ssse3) ? Cipher::x86_ssse3
                                          : Cipher::portable;
}

Ghash best_ghash() noexcept {
    return supported(Ghash::x86_vpclmul)  ? Ghash::x86_vpclmul
           : supported(Ghash::x86_pclmul) ? Ghash::x86_pclmul
                                          : Ghash::portable;
}

void setup_cipher(Cipher id, const Key256& key, CipherState& cipher) noexcept {
    expand(key, cipher.keys, supported(Cipher::x86_avx2) ? avx2_twice : ssse3_twice);
    fold_box_constant(cipher.keys);
    switch (id) {
    case Cipher::x86_avx2:
        cipher.engine = skylake_core() ? skylake_engine : avx2_engine;
        break;
    case Cipher::x86_gfni:
        cipher.engine = gfni_engine;
        break;
    case Cipher::x86_avx512_vbmi:
        cipher.engine = vbmi_engine;
        break;
    default:
        cipher.engine = ssse3_engine;
        break;
    }
}

GhashFunction setup_ghash(Ghash id, GhashPowers& powers) noexcept {
    pclmul_powers(powers.data());
    return id == Ghash::x86_vpclmul ? vpclmul_hash : pclmul_hash;
}

} // namespace mkv::detail::arch
