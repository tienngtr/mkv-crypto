// SPDX-License-Identifier: MIT
#ifndef INCLUDED_GCM_GHASH_HPP_KBGPO0
#define INCLUDED_GCM_GHASH_HPP_KBGPO0
#include "mkv128/mkv128.hpp"

#include <cstddef>

namespace mkv::detail {

// Absorbs whole 16-byte blocks into the GHASH state. powers[0] holds H; the
// layout of further entries belongs to the implementation.
using GhashFunction = void (*)(Block& state, const Block* powers, const Byte* data,
                               std::size_t blocks) noexcept;

// Portable GHASH in NIST bit order.
void portable_ghash(Block&, const Block*, const Byte*, std::size_t) noexcept;

} // namespace mkv::detail

#endif // INCLUDED_GCM_GHASH_HPP_KBGPO0
