#pragma once
#include "mkv128/mkv128.hpp"

namespace mkv::detail {
// Portable GHASH over whole 16-byte blocks, in NIST bit order.
void scalar_hash(Tag&, const Tag*, const Byte*, std::size_t) noexcept;
} // namespace mkv::detail
