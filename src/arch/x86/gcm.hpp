// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_X86_GCM_HPP_FHGtnk
#define INCLUDED_ARCH_X86_GCM_HPP_FHGtnk
#include "gcm/state.hpp"

namespace mkv::detail::x86 {
// CTR batches for every SIMD cipher, with SSSE3 for short runs and tails.
void gcm_ctr(const GcmState&, const Iv96&, CtrRun&) noexcept;
// Open of at least 256 bytes with the AVX2 prefix cipher.
OpenResult gcm_open_avx2_prefix(const GcmState&, const Iv96&, std::span<const Byte> aad,
                                const Byte* in, Byte* out, std::size_t size,
                                const Gcm::Tag& tag) noexcept;
} // namespace mkv::detail::x86

#endif // INCLUDED_ARCH_X86_GCM_HPP_FHGtnk
