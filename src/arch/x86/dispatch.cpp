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

// The AVX2 prefix open path keeps round keys with each byte replicated to 32
// bits and the per-nonce prefix in its context.
struct Avx2WideContext {
    alignas(32) std::uint32_t wide[16 * round_keys];
    Block prefix;
};
static_assert(sizeof(Avx2WideContext) <= sizeof(KeystreamContext));

Avx2WideContext& wide_context(KeystreamContext& context) noexcept {
    return *reinterpret_cast<Avx2WideContext*>(context.bytes.data());
}

const Avx2WideContext& wide_context(const KeystreamContext& context) noexcept {
    return *reinterpret_cast<const Avx2WideContext*>(context.bytes.data());
}

void avx2_wide_setup(const Block* keys, const Iv96& nonce, KeystreamContext& context) noexcept {
    auto& wide = wide_context(context);
    avx2_wide_keys(keys, wide.wide);
    wide.prefix = prepare_prefix(keys, nonce);
}

void avx2_wide_run(const KeystreamContext& context, std::uint32_t counter, Byte* out,
                   const Byte* in) noexcept {
    const auto& wide = wide_context(context);
    avx2_wide_ctr32(wide.wide, wide.prefix, counter, out, in);
}

constexpr FastOpen avx2_prefix_open{32, 4, avx2_wide_setup, avx2_wide_run};

// Runs shorter than this stay on the SSSE3 single-block path.
constexpr unsigned min_batch_blocks = 6;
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
    engine.min_batch_blocks = min_batch_blocks;
    engine.prefix = prepare_prefix;
    engine.batches[0] = {ssse3_prefix_ctr16, 16};
    switch (state.cipher) {
    case Cipher::x86_avx2:
        // The uncached kernels, for comparison with the prefix variants.
        engine.prefix = nullptr;
        engine.batches[0] = {ssse3_ctr16, 16};
        engine.batches[1] = {avx2_ctr32, 32};
        break;
    case Cipher::x86_avx2_prefix:
        engine.batches[1] = {avx2_prefix_ctr32, 32};
        engine.fast_open = &avx2_prefix_open;
        break;
    case Cipher::x86_gfni:
        engine.batches[1] = {gfni_prefix_ctr32, 32};
        break;
    case Cipher::x86_avx512_vbmi:
        engine.batches[1] = {gfni_prefix_ctr32, 32};
        engine.batches[2] = {vbmi_prefix_ctr64, 64};
        break;
    default:
        break;
    }
}

void setup_ghash(GcmState& state) noexcept {
    state.ghash = state.ghash_backend == Ghash::x86_vpclmul ? vpclmul_hash : pclmul_hash;
    pclmul_powers(state.powers.data());
}
} // namespace mkv::detail::arch
