// SPDX-License-Identifier: MIT
// Runs one x86 CTR kernel for cycle estimates and measurements. With a
// kernel name only, it runs one untraced call and then one call between two
// SDE SSC marks, which kernel_cycles.py traces and passes to llvm-mca. With a
// call count, it runs that many calls, for example under `perf stat`.
#include "arch/x86/kernels.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {
using namespace mkv;
using namespace mkv::detail;

// An SSC mark: an fs addr32 nop with the marker value in ebx.
inline void mark(unsigned value) {
    asm volatile("movl %0, %%ebx\n\t.byte 0x64, 0x67, 0x90" ::"r"(value) : "ebx", "memory");
}

alignas(64) Block keys[round_keys];
alignas(64) std::uint32_t wide[16 * round_keys];
alignas(64) Byte input[16 * 64], output[16 * 64];
Iv96 nonce{};
Block prefix{}, block{};

using Ctr = void (*)(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                     const Byte*) noexcept;
using WideCtr = void (*)(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                         const Byte*) noexcept;

struct Kernel {
    const char* name;
    unsigned blocks;
    Ctr ctr;
    WideCtr wide_ctr;
};

// The key and data values do not matter: the kernels do the same work for
// any input. Counter 2 avoids the slow counter-carry path.
constexpr Kernel kernels[] = {
    {"block", 1, nullptr, nullptr},
    {"ssse3", 16, ssse3_ctr16, nullptr},
    {"ssse3-prefix", 16, ssse3_prefix_ctr16, nullptr},
    {"avx2", 32, avx2_ctr32, nullptr},
    {"avx2-prefix", 32, avx2_prefix_ctr32, nullptr},
    {"avx2-wide", 32, nullptr, avx2_wide_ctr32},
    {"gfni", 32, gfni_prefix_ctr32, nullptr},
    {"gfni-wide", 32, nullptr, gfni_wide_ctr32},
    {"vbmi", 64, vbmi_prefix_ctr64, nullptr},
    {"vbmi-wide", 64, nullptr, vbmi_wide_ctr64},
};

void run(const Kernel& kernel) {
    if (kernel.ctr)
        kernel.ctr(keys, nonce, prefix, 2, output, input);
    else if (kernel.wide_ctr)
        kernel.wide_ctr(wide, prefix, 2, output, input);
    else
        block = ssse3_block(keys, block);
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
    if (argc > 2) {
        for (long i = std::atol(argv[2]); i > 0; --i)
            run(*kernel);
    } else {
        run(*kernel);
        mark(0x111);
        run(*kernel);
        mark(0x222);
    }
    std::printf("%u\n", kernel->blocks);
    return output[0] == 1 && block[0] == 1;
}
