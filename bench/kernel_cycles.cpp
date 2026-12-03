// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Runs one CTR kernel for cycle estimates and measurements. With a call
// count, it runs that many calls, for example under `perf stat` or Android's
// `simpleperf stat`. On x86 with a kernel name only, it runs one untraced
// call and then one call between two SDE SSC marks, which kernel_cycles.py
// traces and passes to llvm-mca.
#if defined(__x86_64__)
#include "arch/x86/kernels.hpp"
#elif defined(__aarch64__)
#include "arch/arm64/kernels.hpp"
#endif

#include "engine/engine.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using namespace mkv;
using namespace mkv::detail;

#if defined(__x86_64__)
// An SSC mark: an fs addr32 nop with the marker value in ebx.
inline void mark(unsigned value) {
    asm volatile("movl %0, %%ebx\n\t.byte 0x64, 0x67, 0x90" ::"r"(value) : "ebx", "memory");
}
#endif

alignas(64) Schedule keys;
alignas(64) WideKeys wide;
alignas(64) Byte input[16 * 88], output[16 * 64];
alignas(64) Block powers[16];
Iv96 nonce{};
Key256 key{};
Block prefix{}, block{}, hash{};

using Ctr = void (*)(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                     const Byte*) noexcept;
using WideCtr = void (*)(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                         const Byte*) noexcept;
using Ghash = void (*)(Block&, const Block*, const Byte*, std::size_t) noexcept;

struct Kernel {
    const char* name;
    unsigned blocks;
    Ctr ctr;
    WideCtr wide_ctr;
    Ghash ghash = nullptr;
    DoubleRound expand = nullptr;
    // For the single-block kernels.
    Block (*single)(const Block*, Block) noexcept = nullptr;
};

// The key and data values do not matter: the kernels do the same work for
// any input. Counter 2 avoids the slow counter-carry path. The GHASH
// kernels absorb the 88 ciphertext blocks of a 1,400-byte packet; the
// expand kernels run the key schedule once.
#if defined(__x86_64__)
constexpr auto single_block = ssse3_block;
constexpr Kernel kernels[] = {
    {"block", 1, nullptr, nullptr},
    {"ssse3-prefix", 16, ssse3_prefix_ctr16, nullptr},
    {"ssse3-wide", 16, nullptr, ssse3_wide_ctr16},
    {"avx2-2", 2, avx2_ctr2, nullptr},
    {"avx2-4", 4, avx2_ctr4, nullptr},
    {"avx2-6", 6, avx2_ctr6, nullptr},
    {"avx2-8", 8, avx2_ctr8, nullptr},
    {"avx2-prefix", 32, avx2_prefix_ctr32, nullptr},
    {"avx2-wide", 32, nullptr, avx2_wide_ctr32},
    {"gfni", 32, gfni_prefix_ctr32, nullptr},
    {"gfni-wide", 32, nullptr, gfni_wide_ctr32},
    {"vbmi", 64, vbmi_prefix_ctr64, nullptr},
    {"vbmi-wide", 64, nullptr, vbmi_wide_ctr64},
    {"pclmul", 88, nullptr, nullptr, pclmul_hash},
    {"vpclmul", 88, nullptr, nullptr, vpclmul_hash},
    {"expand-ssse3", 1, nullptr, nullptr, nullptr, ssse3_double_round},
    {"expand-avx2", 1, nullptr, nullptr, nullptr, avx2_double_round},
};
constexpr auto ghash_powers = pclmul_powers;
#elif defined(__aarch64__)
constexpr auto single_block = armv8::neon_block;
constexpr Kernel kernels[] = {
    {"block", 1, nullptr, nullptr},
    {"neon", 16, armv8::neon_prefix_ctr16, nullptr},
    {"neon-2", 2, armv8::neon_ctr2, nullptr},
    {"neon-3", 3, armv8::neon_ctr3, nullptr},
    {"neon-4", 4, armv8::neon_ctr4, nullptr},
    {"neon-6", 6, armv8::neon_ctr6, nullptr},
    {"neon-wide", 16, nullptr, armv8::neon_wide_ctr16},
    {"pmull", 88, nullptr, nullptr, pmull_hash},
    {"expand-neon", 1, nullptr, nullptr, nullptr, armv8::neon_double_round},
    // The EOR3 kernels need FEAT_SHA3.
    {"sha3-block", 1, nullptr, nullptr, nullptr, nullptr, sha3::neon_block},
    {"sha3", 16, sha3::neon_prefix_ctr16, nullptr},
    {"sha3-2", 2, sha3::neon_ctr2, nullptr},
    {"sha3-3", 3, sha3::neon_ctr3, nullptr},
    {"sha3-4", 4, sha3::neon_ctr4, nullptr},
    {"sha3-6", 6, sha3::neon_ctr6, nullptr},
    {"sha3-wide", 16, nullptr, sha3::neon_wide_ctr16},
    {"expand-sha3", 1, nullptr, nullptr, nullptr, sha3::neon_double_round},
};
constexpr auto ghash_powers = pmull_powers;
#endif

void run(const Kernel& kernel) {
    if (kernel.ctr)
        kernel.ctr(keys.data(), nonce, prefix, 2, output, input);
    else if (kernel.wide_ctr)
        kernel.wide_ctr(wide.data(), prefix, 2, output, input);
    else if (kernel.ghash)
        kernel.ghash(hash, powers, input, kernel.blocks);
    else if (kernel.expand)
        expand(key, keys, kernel.expand);
    else
        block = (kernel.single ? kernel.single : single_block)(keys.data(), block);
    asm volatile("" ::: "memory");
}

} // namespace

int main(int argc, char** argv) {
    const Kernel* kernel = nullptr;
    for (const auto& k : kernels)
        if (argc > 1 && std::strcmp(argv[1], k.name) == 0)
            kernel = &k;
    if (!kernel) {
        std::fprintf(stderr, "usage: mkv_kernel_cycles KERNEL [CALLS]\nkernels:");
        for (const auto& k : kernels)
            std::fprintf(stderr, " %s", k.name);
        std::fprintf(stderr, "\n");
        return 2;
    }
    powers[0][0] = 0x42;
    ghash_powers(powers);
    if (argc > 2) {
        for (long i = std::atol(argv[2]); i > 0; --i)
            run(*kernel);
    } else {
#if defined(__x86_64__)
        run(*kernel);
        mark(0x111);
        run(*kernel);
        mark(0x222);
#else
        std::fprintf(stderr, "give a call count\n");
        return 2;
#endif
    }
    std::printf("%u\n", kernel->blocks);
    return output[0] == 1 && block[0] == 1 && hash[0] == 1;
}
