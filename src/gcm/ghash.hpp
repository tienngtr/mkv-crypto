// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_GCM_GHASH_HPP_KBGPO0
#define INCLUDED_GCM_GHASH_HPP_KBGPO0
#include "mkv128/mkv128.hpp"

#include <array>
#include <cstddef>

namespace mkv::detail {

// H, or the powers of H for carryless-multiply implementations, in a layout
// of their own.
using GhashPowers = std::array<Block, 8>;

// Absorbs whole 16-byte blocks into the GHASH state. powers[0] holds H; the
// layout of further entries belongs to the implementation.
using GhashFunction = void (*)(Block& state, const Block* powers, const Byte* data,
                               std::size_t blocks) noexcept;

// Portable GHASH in NIST bit order.
void portable_ghash(Block&, const Block*, const Byte*, std::size_t) noexcept;
// The same with integer multiplications (backend::Ghash::portable_mul), and
// the powers of H it takes in place of H.
void portable_mul_ghash(Block&, const Block*, const Byte*, std::size_t) noexcept;
void portable_mul_powers(Block* powers) noexcept;

} // namespace mkv::detail

#endif // INCLUDED_GCM_GHASH_HPP_KBGPO0
