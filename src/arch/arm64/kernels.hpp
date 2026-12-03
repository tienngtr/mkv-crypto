// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_ARM64_KERNELS_HPP_Wm4dQe
#define INCLUDED_ARCH_ARM64_KERNELS_HPP_Wm4dQe
// AArch64 MKV-128 and GHASH kernels. Advanced SIMD is part of the AArch64
// baseline. The PMULL kernels must only be called after runtime detection.
#include "engine/engine.hpp"
#include "mkv128/mkv128.hpp"

#include <cstddef>
#include <cstdint>

namespace mkv::detail {

// The NEON kernels for baseline Armv8-A in armv8, and the same kernels in sha3,
// built with EOR3 for processors with FEAT_SHA3.
namespace armv8 {

#include "arch/arm64/neon_declarations.inc"

}

namespace sha3 {

#include "arch/arm64/neon_declarations.inc"

}

void pmull_hash(Block&, const Block*, const Byte*, std::size_t) noexcept;
void pmull_powers(Block*) noexcept;

} // namespace mkv::detail

#endif // INCLUDED_ARCH_ARM64_KERNELS_HPP_Wm4dQe
