// SPDX-License-Identifier: MIT
// Runtime dispatch for x86-64. Compiled for baseline x86-64 only.
#include "arch/dispatch.hpp"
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

// The open paths of the prefix kernels keep round keys with each byte
// replicated to 32 bits and the per-nonce prefix in their context.
struct WideContext {
    alignas(64) std::uint32_t wide[16 * round_keys];
    Block prefix;
};
static_assert(sizeof(WideContext) <= sizeof(KeystreamContext));
static_assert(alignof(WideContext) <= alignof(KeystreamContext));

using WideKeysFunction = void (*)(const Block*, std::uint32_t*) noexcept;
using WideCtrFunction = void (*)(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                                 const Byte*) noexcept;

template <WideKeysFunction Keys>
void wide_setup(const Block* keys, const Iv96& nonce, KeystreamContext& context) noexcept {
    auto& wide = *reinterpret_cast<WideContext*>(context.bytes.data());
    Keys(keys, wide.wide);
    wide.prefix = prepare_prefix(keys, nonce);
}

template <WideCtrFunction Run>
void wide_run(const KeystreamContext& context, std::uint32_t counter, Byte* out,
              const Byte* in) noexcept {
    const auto& wide = *reinterpret_cast<const WideContext*>(context.bytes.data());
    Run(wide.wide, wide.prefix, counter, out, in);
}

// A single SSSE3 block costs about 600 cycles. A 32-block AVX2 or GFNI batch
// costs about four, and a 64-block AVX-512 VBMI batch fewer than three, so
// runs from those sizes up use a batch. The SSSE3 16-block batch costs more
// than either 32-block batch.
constexpr unsigned avx2_min_blocks = 4;
constexpr unsigned vbmi_min_blocks = 3;

// Final runs longer than the tail use one more batch rather than single
// blocks; see FastOpen.
constexpr FastOpen avx2_prefix_open{32, avx2_min_blocks - 1, wide_setup<avx2_wide_keys>,
                                    wide_run<avx2_wide_ctr32>};
constexpr FastOpen gfni_open{32, avx2_min_blocks - 1, wide_setup<gfni_wide_keys>,
                             wide_run<gfni_wide_ctr32>};
constexpr FastOpen vbmi_open{64, vbmi_min_blocks - 1, wide_setup<gfni_wide_keys>,
                             wide_run<vbmi_wide_ctr64>};

// Runs shorter than this stay on the SSSE3 single-block path when the SSSE3
// batch is the only one.
constexpr unsigned ssse3_min_blocks = 6;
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
    auto& engine = state.engine;
    engine.block = ssse3_block;
    engine.prefix = prepare_prefix;
    switch (state.cipher) {
    case Cipher::x86_avx2:
        // The uncached kernels, for comparison with the prefix variants.
        engine.prefix = nullptr;
        engine.batches[0] = {ssse3_ctr16, 16};
        engine.batches[1] = {avx2_ctr32, 32};
        engine.min_batch_blocks = ssse3_min_blocks;
        break;
    case Cipher::x86_avx2_prefix:
        engine.batches[0] = {avx2_prefix_ctr32, 32};
        engine.min_batch_blocks = avx2_min_blocks;
        engine.fast_open = &avx2_prefix_open;
        break;
    case Cipher::x86_gfni:
        engine.batches[0] = {gfni_prefix_ctr32, 32};
        engine.min_batch_blocks = avx2_min_blocks;
        engine.fast_open = &gfni_open;
        break;
    case Cipher::x86_avx512_vbmi:
        engine.batches[0] = {vbmi_prefix_ctr64, 64};
        engine.min_batch_blocks = vbmi_min_blocks;
        engine.fast_open = &vbmi_open;
        break;
    default:
        engine.batches[0] = {ssse3_prefix_ctr16, 16};
        engine.min_batch_blocks = ssse3_min_blocks;
        break;
    }
}

void setup_ghash(GcmState& state) noexcept {
    state.ghash = state.ghash_backend == Ghash::x86_vpclmul ? vpclmul_hash : pclmul_hash;
    pclmul_powers(state.powers.data());
}
} // namespace mkv::detail::arch
