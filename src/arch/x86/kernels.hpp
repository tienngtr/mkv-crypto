#pragma once
// x86-64 MKV-128 and GHASH kernels. Each is compiled with the instruction
// set extensions it needs and must only be called after runtime detection.
#include "mkv128/mkv128.hpp"

namespace mkv::detail {

// Prefix shared by the cached counter kernels. The counter kernels store
// keystream if the input is null, or XOR a full tile directly with the input.
Tag prepare_prefix(const Tag*, const Nonce&) noexcept;
void ssse3_ctr16(const Tag*, const Nonce&, const Tag&, std::uint32_t, Byte*, const Byte*) noexcept;
void ssse3_prefix_ctr16(const Tag*, const Nonce&, const Tag&, std::uint32_t, Byte*,
                        const Byte*) noexcept;
void avx2_ctr32(const Tag*, const Nonce&, const Tag&, std::uint32_t, Byte*, const Byte*) noexcept;
void avx2_prefix_ctr32(const Tag*, const Nonce&, const Tag&, std::uint32_t, Byte*,
                       const Byte*) noexcept;
bool avx2_sbox_selftest() noexcept;
// Round keys with each byte replicated to 32 bits (19 * 16 words), and the
// AVX2 cached CTR kernel that takes them.
void avx2_wide_keys(const Tag*, std::uint32_t*) noexcept;
void avx2_wide_ctr32(const std::uint32_t*, const Tag&, std::uint32_t, Byte*, const Byte*) noexcept;
void gfni_prefix_ctr32(const Tag*, const Nonce&, const Tag&, std::uint32_t, Byte*,
                       const Byte*) noexcept;
void vbmi_prefix_ctr64(const Tag*, const Nonce&, const Tag&, std::uint32_t, Byte*,
                       const Byte*) noexcept;
void pclmul_hash(Tag&, const Tag*, const Byte*, std::size_t) noexcept;
void vpclmul_hash(Tag&, const Tag*, const Byte*, std::size_t) noexcept;
void pclmul_powers(Tag*) noexcept;

} // namespace mkv::detail
