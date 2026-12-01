// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV_TYPES_HPP_AJHXcS
#define INCLUDED_MKV_TYPES_HPP_AJHXcS

#include <array>
#include <cstdint>

namespace mkv {

using Byte = std::uint8_t;

// One MKV-128 block.
using Block = std::array<Byte, 16>;

// MKV-128 key sizes. The draft also defines 128- and 192-bit keys; only the
// 256-bit key is implemented so far.
using Key256 = std::array<Byte, 32>;

namespace backend {

// Implementations, defined in <mkv/backend.hpp>, which is needed only to
// choose a specific one, for example in tests and benchmarks.
enum class Cipher : std::uint8_t;
enum class Ghash : std::uint8_t;

} // namespace backend
} // namespace mkv

#endif // INCLUDED_MKV_TYPES_HPP_AJHXcS
