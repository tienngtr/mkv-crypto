// SPDX-License-Identifier: MIT
#ifndef INCLUDED_COMMON_BYTES_HPP_m7Tq2L
#define INCLUDED_COMMON_BYTES_HPP_m7Tq2L

#include "common/compiler.hpp"

#include <mkv/types.hpp>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <span>

namespace mkv::detail {

// out = in ^ stream for size bytes; in may be out itself.
inline void xor_bytes(Byte* out, const Byte* in, const Byte* stream, std::size_t size) noexcept {
    std::size_t i = 0;
    for (; i + 8 <= size; i += 8) {
        std::uint64_t a, b;
        std::memcpy(&a, in + i, 8);
        std::memcpy(&b, stream + i, 8);
        a ^= b;
        std::memcpy(out + i, &a, 8);
    }
    for (; i < size; ++i)
        out[i] = in[i] ^ stream[i];
}

// Whether input and output are the same buffer or disjoint, as the modes
// require. std::less gives a total order on pointers.
inline bool same_or_disjoint(std::span<const Byte> in, std::span<const Byte> out) noexcept {
    if (in.empty() || in.data() == out.data())
        return true;
    const std::less<const Byte*> before;
    return !before(in.data(), out.data() + out.size()) ||
           !before(out.data(), in.data() + in.size());
}

// Compares two equally long byte strings in constant time.
inline bool equal_in_constant_time(std::span<const Byte> a, std::span<const Byte> b) noexcept {
    unsigned difference = 0;
    for (std::size_t i = 0; i < a.size(); ++i)
        difference |= a[i] ^ b[i];
    return value_barrier(difference) == 0;
}

// Compares two tags in constant time, eight bytes at a time.
inline bool tags_equal(const Block& expected, const Block& received) noexcept {
    std::uint64_t difference = 0;
    for (std::size_t i = 0; i < expected.size(); i += 8) {
        std::uint64_t a, b;
        std::memcpy(&a, expected.data() + i, 8);
        std::memcpy(&b, received.data() + i, 8);
        difference |= a ^ b;
    }
    // Require the complete reduction before using the authentication result.
    return value_barrier(difference) == 0;
}

} // namespace mkv::detail

#endif // INCLUDED_COMMON_BYTES_HPP_m7Tq2L
