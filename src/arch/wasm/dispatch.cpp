// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Dispatch for WebAssembly. SIMD128 is chosen at build time: the engine
// either has it for the whole module or cannot load the module.
#include "arch/dispatch.hpp"

#include "arch/wasm/kernels.hpp"

#include <array>

namespace mkv::detail::arch {
namespace {

using backend::Cipher;
using backend::Ghash;

constexpr std::array cipher_list{Cipher::portable, Cipher::wasm_simd128};
constexpr std::array ghash_list{Ghash::portable, Ghash::portable_mul, Ghash::wasm_simd128};

// Batches and plan, with costs in nanoseconds per call under Node.js 26
// (V8) on a Ryzen 7 PRO 6850HS (Zen 3+); a single block takes 163. The
// single-block layout is latency-bound, so two and three blocks cost 1.4
// and 2.1 single blocks.
constexpr CtrBatches simd128_batches{
    {{.run = simd128_ctr2, .width = 2, .cost = 235, .uses_prefix = false},
     {.run = simd128_ctr3, .width = 3, .cost = 345, .uses_prefix = false},
     {.run = simd128_prefix_ctr16, .width = 16, .cost = 869}}
};

constexpr auto simd128_plan = make_ctr_plan(simd128_batches, 163);

// Final fast open runs of up to four single blocks (652 ns) cost less than
// a batch with prepared keys (790 ns).
constexpr WideBatch simd128_wide{
    .width = 16,
    .batch_tail_blocks = 4,
    .wide_keys = simd128_wide_keys,
    .run = simd128_wide_ctr16,
};

constexpr LaneBatch simd128_lanes{
    .width = 16,
    .wide_keys = simd128_wide_keys,
    .run = simd128_lanes_ctr16,
};

constexpr CipherEngine simd128_engine{
    .block = simd128_block,
    .batches = simd128_batches,
    .plan = &simd128_plan,
    .prefix = simd128_prepare_prefix,
    .prefixes = simd128_prepare_prefixes,
    .wide = &simd128_wide,
    .lanes = &simd128_lanes,
    .fast_open = true,
};

} // namespace

std::span<const Cipher> ciphers() noexcept { return cipher_list; }

std::span<const Ghash> ghashes() noexcept { return ghash_list; }

bool supported(Cipher cipher) noexcept { return cipher == Cipher::wasm_simd128; }

bool supported(Ghash ghash) noexcept { return ghash == Ghash::wasm_simd128; }

Cipher best_cipher() noexcept { return Cipher::wasm_simd128; }

// The dot-product GHASH is 2.4 times faster than portable-mul per block
// under V8 and SpiderMonkey on x86-64, but on phones it ranged from 15%
// faster (Cortex-A76) to 50-100% slower (probably Cortex-A720), and a
// module cannot tell which core it runs on. Callers that target desktops
// can select it.
Ghash best_ghash() noexcept { return fallback_ghash; }

void setup_cipher(Cipher, std::span<const Byte, 32> key, CipherState& cipher) noexcept {
    expand(key, cipher.keys, simd128_double_round);
    fold_sbox_constant(cipher.keys);
    cipher.engine = simd128_engine;
}

BlockBatches block_batches(Cipher) noexcept { return {simd128_blocks16, simd128_inverse_blocks16}; }

GhashFunction setup_ghash(Ghash, GhashPowers& powers) noexcept {
    simd128_ghash_powers(powers.data());
    return simd128_ghash;
}

} // namespace mkv::detail::arch
