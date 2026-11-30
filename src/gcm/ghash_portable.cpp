// SPDX-License-Identifier: MIT
#include "common/compiler.hpp"
#include "gcm/ghash.hpp"

namespace mkv::detail {

// NIST bit ordering, with the polynomial and accumulator in two 64-bit limbs.
void portable_ghash(Block& value, const Block* h, const Byte* data, std::size_t blocks) noexcept {
    auto hi = load_be64(value.data());
    auto lo = load_be64(value.data() + 8);
    const auto h_hi = load_be64(h[0].data());
    const auto h_lo = load_be64(h[0].data() + 8);
    while (blocks--) {
        const auto x_hi = hi ^ load_be64(data);
        const auto x_lo = lo ^ load_be64(data + 8);
        auto v_hi = h_hi;
        auto v_lo = h_lo;
        hi = lo = 0;
        for (auto bits : {x_hi, x_lo}) {
            for (unsigned i = 0; i < 64; ++i) {
                // Keep Clang from converting the masked XOR to a branch.
                const auto mask = value_barrier(std::uint64_t{0} - (bits >> 63));
                hi ^= v_hi & mask;
                lo ^= v_lo & mask;
                const auto carry = std::uint64_t{0} - (v_lo & 1);
                v_lo = (v_lo >> 1) | (v_hi << 63);
                v_hi = (v_hi >> 1) ^ (carry & 0xe100000000000000ULL);
                bits <<= 1;
            }
        }
        data += 16;
    }
    store_be64(value.data(), hi);
    store_be64(value.data() + 8, lo);
}

} // namespace mkv::detail
