// SPDX-License-Identifier: MIT
#include "arch/x86/pclmul_common.hpp"

namespace mkv::detail {
using namespace clmul;
namespace {
// Reverse the bits of each byte with two nibble-table lookups.
V reverse_bits(V x) {
    const auto nibble = _mm_set1_epi8(15);
    const auto low = _mm_setr_epi8(0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15);
    const auto high =
        _mm_setr_epi8(0x00, char(0x80), 0x40, char(0xc0), 0x20, char(0xa0), 0x60, char(0xe0), 0x10,
                      char(0x90), 0x50, char(0xd0), 0x30, char(0xb0), 0x70, char(0xf0));
    return _mm_shuffle_epi8(high, x & nibble) |
           _mm_shuffle_epi8(low, _mm_srli_epi16(x, 4) & nibble);
}

} // namespace

void pclmul_powers(Block* powers) noexcept {
    auto base = reverse_bits(load(powers[0].data()));
    auto adj = base;
    for (unsigned i = 0; i < 4; ++i) {
        _mm_storeu_si128(reinterpret_cast<V*>(powers[i].data()), adj);
        if (i != 3)
            adj = finish(multiply(adj, base));
    }
}

void pclmul_hash(Block& state, const Block* powers, const Byte* data, std::size_t count) noexcept {
    auto value = reverse_bits(load(state.data()));
    const auto h1 = load(powers[0].data());
    const auto h2 = load(powers[1].data());
    const auto h3 = load(powers[2].data());
    const auto h4 = load(powers[3].data());
    if (count >= 16) {
        // Eight blocks per reduction halve the serial multiply-reduce chain.
        // H^5..H^8 are derived here so the key context keeps its layout.
        const auto h5 = finish(multiply(h4, h1));
        const auto h6 = finish(multiply(h4, h2));
        const auto h7 = finish(multiply(h4, h3));
        const auto h8 = finish(multiply(h4, h4));
        while (count >= 8) {
            auto sum = multiply(value ^ reverse_bits(load(data)), h8);
            sum.add(multiply(reverse_bits(load(data + 16)), h7));
            sum.add(multiply(reverse_bits(load(data + 32)), h6));
            sum.add(multiply(reverse_bits(load(data + 48)), h5));
            sum.add(multiply(reverse_bits(load(data + 64)), h4));
            sum.add(multiply(reverse_bits(load(data + 80)), h3));
            sum.add(multiply(reverse_bits(load(data + 96)), h2));
            sum.add(multiply(reverse_bits(load(data + 112)), h1));
            value = finish(sum);
            data += 128;
            count -= 8;
        }
    }
    while (count >= 4) {
        auto sum = multiply(value ^ reverse_bits(load(data)), h4);
        sum.add(multiply(reverse_bits(load(data + 16)), h3));
        sum.add(multiply(reverse_bits(load(data + 32)), h2));
        sum.add(multiply(reverse_bits(load(data + 48)), h1));
        value = finish(sum);
        data += 64;
        count -= 4;
    }
    while (count--) {
        value = finish(multiply(value ^ reverse_bits(load(data)), h1));
        data += 16;
    }
    _mm_storeu_si128(reinterpret_cast<V*>(state.data()), reverse_bits(value));
}
} // namespace mkv::detail
