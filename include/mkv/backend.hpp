// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV_BACKEND_HPP_H2lVRI
#define INCLUDED_MKV_BACKEND_HPP_H2lVRI
// Advanced API for choosing specific implementations, mainly for tests and
// benchmarks. Each mode's create function takes these choices; applications
// normally use the automatic selection of its constructor.

#include <cstdint>
#include <span>
#include <string_view>

namespace mkv::backend {

// Every enumerator exists on every platform. Implementations for another
// architecture, or excluded from the build, report as unavailable.
enum class Cipher : std::uint8_t {
    automatic,
    portable,
    x86_ssse3,
    x86_avx2,
    x86_gfni,
    x86_avx512_vbmi,
    arm64_neon,
    arm64_neon_sha3,
    wasm_simd128,
};

enum class Ghash : std::uint8_t {
    automatic,
    portable,
    // Portable, with integer multiplications: faster on 64-bit targets
    // without carryless multiplication, but constant-time only where 64-bit
    // MUL takes the same time for every operand (on RISC-V, guaranteed by
    // Zkt). Chosen automatically without carryless multiplication only on
    // x86-64 and AArch64, and in every WebAssembly build.
    portable_mul,
    x86_pclmul,
    x86_vpclmul,
    arm64_pmull,
    wasm_simd128,
};

// Whether the implementation is compiled in and supported by this machine.
// `automatic` is always available.
[[nodiscard]] bool available(Cipher cipher) noexcept;
[[nodiscard]] bool available(Ghash ghash) noexcept;

// Stable names such as "portable" or "x86-avx2".
[[nodiscard]] std::string_view name(Cipher cipher) noexcept;
[[nodiscard]] std::string_view name(Ghash ghash) noexcept;

// The implementations compiled into this build, excluding `automatic`.
// Some may still be unsupported by this machine.
[[nodiscard]] std::span<const Cipher> ciphers() noexcept;
[[nodiscard]] std::span<const Ghash> ghashes() noexcept;

} // namespace mkv::backend

#endif // INCLUDED_MKV_BACKEND_HPP_H2lVRI
