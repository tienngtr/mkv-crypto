// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_ARM64_KERNELS_HPP_Wm4dQe
#define INCLUDED_ARCH_ARM64_KERNELS_HPP_Wm4dQe
// AArch64 MKV-128 and GHASH kernels. Advanced SIMD is part of the AArch64
// baseline. The PMULL kernels must only be called after runtime detection.
#include "mkv128/mkv128.hpp"

#include <cstddef>
#include <cstdint>

namespace mkv::detail {

// The NEON S-box omits the constant 0x01 output offset, so these take round
// keys adjusted by fold_box_constant, except neon_twice for the key schedule.
void neon_twice(const Block*, Block*) noexcept;
Block neon_block(const Block*, Block) noexcept;
Block neon_prepare_prefix(const Block*, const Iv96&) noexcept;
// neon_prepare_prefix for count nonces, three at a time.
void neon_prepare_prefixes(const Block*, const Iv96*, Block*, std::size_t) noexcept;
// 2, 3, 4 or 6 blocks in the single-block layout, for short runs; they
// ignore the prefix.
void neon_ctr2(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void neon_ctr3(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void neon_ctr4(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void neon_ctr6(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void neon_prefix_ctr16(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                       const Byte*) noexcept;
// Round keys with each byte replicated to 32 bits (19 * 16 words), and the
// cached CTR kernel that takes them.
void neon_wide_keys(const Block*, std::uint32_t*) noexcept;
void neon_wide_ctr16(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                     const Byte*) noexcept;
// Keystream blocks with a nonce per lane: block i uses the cached prefix
// prefixes[i] and the counter counters[i].
void neon_lanes_ctr16(const std::uint32_t*, const Block*, const std::uint32_t*, Byte*) noexcept;
bool neon_sbox_selftest() noexcept;

void pmull_hash(Block&, const Block*, const Byte*, std::size_t) noexcept;
void pmull_powers(Block*) noexcept;
} // namespace mkv::detail

#endif // INCLUDED_ARCH_ARM64_KERNELS_HPP_Wm4dQe
