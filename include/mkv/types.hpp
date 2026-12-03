// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV_TYPES_HPP_AJHXcS
#define INCLUDED_MKV_TYPES_HPP_AJHXcS

#include <array>
#include <cstdint>

namespace mkv {

using Byte = std::uint8_t;

// One MKV-128 block.
using Block = std::array<Byte, 16>;

// MKV-128 key sizes. TCVN 14263:2024 also defines 128- and 192-bit keys;
// only the 256-bit key is implemented so far. The modes' constructors take
// a key of a fixed size, which an array of that size or a fixed-size span
// of a larger buffer gives; their create functions take one of any size
// and check it.
using Key256 = std::array<Byte, 32>;

namespace backend {

// Implementations, defined in <mkv/backend.hpp>, which is needed only to
// choose a specific one, for example in tests and benchmarks.
enum class Cipher : std::uint8_t;
enum class Ghash : std::uint8_t;

} // namespace backend
} // namespace mkv

#endif // INCLUDED_MKV_TYPES_HPP_AJHXcS
