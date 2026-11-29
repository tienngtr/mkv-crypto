// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_X86_KERNELS_HPP_nKYrkY
#define INCLUDED_ARCH_X86_KERNELS_HPP_nKYrkY
// x86-64 MKV-128 and GHASH kernels. Each is compiled with the instruction
// set extensions it needs and must only be called after runtime detection.
#include "mkv128/mkv128.hpp"

namespace mkv::detail {

// The SIMD S-boxes omit the constant 0x01 output offset of the S-box, so
// their round keys absorb it; see fold_box_constant.
Block ssse3_twice(const Block*, Block) noexcept;
Block ssse3_block(const Block*, Block) noexcept;
inline void fold_box_constant(Block* keys) noexcept {
    // Both linear layers preserve a uniform byte of 0x01. Absorb the output
    // offset of each S-box layer in the next key, including final whitening.
    for (unsigned round = 1; round < round_keys; ++round)
        for (auto& byte : keys[round])
            byte ^= 1;
}

// Prefix shared by the cached counter kernels. The counter kernels store
// keystream if the input is null, or XOR a full tile directly with the input.
Block prepare_prefix(const Block*, const Iv96&) noexcept;
void ssse3_ctr16(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                 const Byte*) noexcept;
void ssse3_prefix_ctr16(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                        const Byte*) noexcept;
void avx2_ctr32(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                const Byte*) noexcept;
void avx2_prefix_ctr32(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                       const Byte*) noexcept;
bool avx2_sbox_selftest() noexcept;
// Round keys with each byte replicated to 32 bits (19 * 16 words), and the
// AVX2 cached CTR kernel that takes them.
void avx2_wide_keys(const Block*, std::uint32_t*) noexcept;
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
void pclmul_hash(Block&, const Block*, const Byte*, std::size_t) noexcept;
void vpclmul_hash(Block&, const Block*, const Byte*, std::size_t) noexcept;
void pclmul_powers(Block*) noexcept;

} // namespace mkv::detail

#endif // INCLUDED_ARCH_X86_KERNELS_HPP_nKYrkY
