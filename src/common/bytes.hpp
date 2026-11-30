// SPDX-License-Identifier: MIT
#ifndef INCLUDED_COMMON_BYTES_HPP_m7Tq2L
#define INCLUDED_COMMON_BYTES_HPP_m7Tq2L

#include <mkv/types.hpp>

#include <cstdint>
#include <cstring>
#include <span>

namespace mkv::detail {

// out = in ^ stream, eight bytes at a time. in and stream hold at least
// out.size() bytes; in may be out itself.
inline void xor_bytes(std::span<Byte> out, const Byte* in, const Byte* stream) noexcept {
    const auto size = out.size();
    std::size_t i = 0;
    for (; i + 8 <= size; i += 8) {
        std::uint64_t a, b;
        std::memcpy(&a, in + i, 8);
        std::memcpy(&b, stream + i, 8);
        a ^= b;
        std::memcpy(out.data() + i, &a, 8);
    }
    for (; i < size; ++i)
        out[i] = in[i] ^ stream[i];
}

} // namespace mkv::detail

#endif // INCLUDED_COMMON_BYTES_HPP_m7Tq2L
