// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_X86_KERNELS_HPP_nKYrkY
#define INCLUDED_ARCH_X86_KERNELS_HPP_nKYrkY
// x86-64 MKV-128 and GHASH kernels. Each is compiled with the instruction
// set extensions it needs and must only be called after runtime detection.
#include "engine/engine.hpp"
#include "mkv128/mkv128.hpp"

namespace mkv::detail {

// The SIMD S-boxes omit the constant 0x01 output offset of the S-box, so
// their round keys absorb it; see fold_sbox_constant.
void ssse3_double_round(const Block*, Block*) noexcept;
// The same for both derivations at once in one 256-bit register.
void avx2_double_round(const Block*, Block*) noexcept;
Block ssse3_block(const Block*, Block) noexcept;
// The inverse cipher on one block, with the same schedule.
Block ssse3_inverse_block(const Block*, Block) noexcept;

// Prefix shared by the cached counter kernels. The counter kernels store
// keystream if the input is null, or XOR a full tile directly with the input.
Block prepare_prefix(const Block*, const Iv96&) noexcept;
// prepare_prefix for count nonces, four at a time with AVX2.
void avx2_prepare_prefixes(const Block*, const Iv96*, Block*, std::size_t) noexcept;
void ssse3_prefix_ctr16(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                        const Byte*) noexcept;
// The same with wide keys (see avx2_wide_keys), and with a nonce per lane.
void ssse3_wide_keys(const Block*, std::uint32_t*) noexcept;
void ssse3_wide_ctr16(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                      const Byte*) noexcept;
void ssse3_lanes_ctr16(const std::uint32_t*, const Block*, const Byte*, Byte*) noexcept;
// 2, 4, 6 or 8 blocks in the single-block layout, for short runs; they
// ignore the prefix.
void avx2_ctr2(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void avx2_ctr4(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void avx2_ctr6(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void avx2_ctr8(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void avx2_prefix_ctr32(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                       const Byte*) noexcept;
bool avx2_sbox_selftest() noexcept;
// Round keys with each byte replicated to 32 bits (19 * 16 words), and the
// AVX2 cached CTR kernel that takes them.
void avx2_wide_keys(const Block*, std::uint32_t*) noexcept;
// The AVX2 prefix kernels with two words per round group, for Intel
// cores derived from Skylake.
void skylake_wide_ctr32(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                        const Byte*) noexcept;
void skylake_lanes_ctr32(const std::uint32_t*, const Block*, const Byte*, Byte*) noexcept;
void skylake_prefix_ctr32(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                          const Byte*) noexcept;
void avx2_wide_ctr32(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                     const Byte*) noexcept;
void gfni_prefix_ctr32(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                       const Byte*) noexcept;
void vbmi_prefix_ctr64(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                       const Byte*) noexcept;
// The same for GFNI and AVX-512 VBMI, whose xtime leaves no LFSR offset.
void gfni_wide_keys(const Block*, std::uint32_t*) noexcept;
void gfni_wide_ctr32(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                     const Byte*) noexcept;
void vbmi_wide_ctr64(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                     const Byte*) noexcept;
// Keystream blocks with a nonce per lane: block i uses the cached prefix
// prefixes[i] and the counter counters[i].
void avx2_lanes_ctr32(const std::uint32_t*, const Block*, const Byte*, Byte*) noexcept;
void gfni_lanes_ctr32(const std::uint32_t*, const Block*, const Byte*, Byte*) noexcept;
void vbmi_lanes_ctr64(const std::uint32_t*, const Block*, const Byte*, Byte*) noexcept;
// Independent blocks for the modes of independent blocks (BlocksFunction):
// batches of 16, 32 or 64 blocks, with SSSE3 single blocks for short tails.
void ssse3_blocks16(const Block*, const Byte*, Byte*, std::size_t, const UnitTweaks*) noexcept;
void avx2_blocks32(const Block*, const Byte*, Byte*, std::size_t, const UnitTweaks*) noexcept;
void skylake_blocks32(const Block*, const Byte*, Byte*, std::size_t, const UnitTweaks*) noexcept;
void gfni_blocks32(const Block*, const Byte*, Byte*, std::size_t, const UnitTweaks*) noexcept;
void vbmi_blocks64(const Block*, const Byte*, Byte*, std::size_t, const UnitTweaks*) noexcept;
// The inverse batches, over the same schedule, with the portable inverse
// cipher for short runs.
void ssse3_inverse_blocks16(const Block*, const Block*, const Byte*, Byte*, std::size_t,
                            const UnitTweaks*) noexcept;
void skylake_inverse_blocks32(const Block*, const Block*, const Byte*, Byte*, std::size_t,
                              const UnitTweaks*) noexcept;
void avx2_inverse_blocks32(const Block*, const Block*, const Byte*, Byte*, std::size_t,
                           const UnitTweaks*) noexcept;
void gfni_inverse_blocks32(const Block*, const Block*, const Byte*, Byte*, std::size_t,
                           const UnitTweaks*) noexcept;
void vbmi_inverse_blocks64(const Block*, const Block*, const Byte*, Byte*, std::size_t,
                           const UnitTweaks*) noexcept;
void pclmul_hash(Block&, const Block*, const Byte*, std::size_t) noexcept;
void vpclmul_hash(Block&, const Block*, const Byte*, std::size_t) noexcept;
void pclmul_powers(Block*) noexcept;

} // namespace mkv::detail

#endif // INCLUDED_ARCH_X86_KERNELS_HPP_nKYrkY
