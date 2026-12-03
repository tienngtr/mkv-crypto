// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_WASM_KERNELS_HPP_Tq3vNb
#define INCLUDED_ARCH_WASM_KERNELS_HPP_Tq3vNb
// WebAssembly SIMD128 MKV-128 kernels. WebAssembly has no runtime feature
// detection: a module that uses SIMD128 does not load on an engine without
// it, so these are compiled only into builds for SIMD128.
#include "engine/engine.hpp"
#include "mkv128/mkv128.hpp"

#include <cstddef>
#include <cstdint>

namespace mkv::detail {

// The SIMD128 S-box omits the constant 0x01 output offset, so these take
// round keys adjusted by fold_sbox_constant, except simd128_double_round for the key
// schedule.
void simd128_double_round(const Block*, Block*) noexcept;
Block simd128_block(const Block*, Block) noexcept;
// The inverse cipher on one block, with the same schedule.
Block simd128_inverse_block(const Block*, Block) noexcept;
Block simd128_prepare_prefix(const Block*, const Iv96&) noexcept;
// simd128_prepare_prefix for count nonces, three at a time.
void simd128_prepare_prefixes(const Block*, const Iv96*, Block*, std::size_t) noexcept;
// 2 or 3 blocks in the single-block layout, for short runs; they ignore
// the prefix.
void simd128_ctr2(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                  const Byte*) noexcept;
void simd128_ctr3(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                  const Byte*) noexcept;
void simd128_prefix_ctr16(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                          const Byte*) noexcept;
// Round keys with each byte replicated to 32 bits, and the cached CTR
// kernel and the lane batch that take them.
void simd128_wide_keys(const Block*, WideKey*) noexcept;
void simd128_wide_ctr16(const WideKey*, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void simd128_lanes_ctr16(const WideKey*, const Block*, const Byte*, Byte*) noexcept;
// Independent blocks (BlocksFunction) in batches of 16.
void simd128_blocks16(const Block*, const Byte*, Byte*, std::size_t, const UnitTweaks*) noexcept;
// The inverse batch, over the same schedule.
void simd128_inverse_blocks16(const Block*, const Block*, const Byte*, Byte*, std::size_t,
                              const UnitTweaks*) noexcept;
bool simd128_sbox_selftest() noexcept;

// GHASH with 16-bit dot products (backend::Ghash::wasm_simd128), and the
// powers of H it takes in place of H.
void simd128_ghash(Block&, const Block*, const Byte*, std::size_t) noexcept;
void simd128_ghash_powers(Block*) noexcept;

} // namespace mkv::detail

#endif // INCLUDED_ARCH_WASM_KERNELS_HPP_Tq3vNb
