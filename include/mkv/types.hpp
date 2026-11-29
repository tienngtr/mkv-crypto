#pragma once

#include <array>
#include <cstdint>

namespace mkv {

using Byte = std::uint8_t;

// One MKV-128 block.
using Block = std::array<Byte, 16>;

// MKV-128 key sizes. The draft also defines 128- and 192-bit keys; only the
// 256-bit key is implemented so far.
using Key256 = std::array<Byte, 32>;
} // namespace mkv
