// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// GHASH with two blocks per 256-bit VPCLMULQDQ; see pclmul_common.hpp.
#include "arch/x86/pclmul_common.hpp"

namespace mkv::detail {

using namespace clmul;

namespace {

using W = __m256i;

W load2(const Byte* p) { return _mm256_loadu_si256(reinterpret_cast<const W*>(p)); }

W load2_reflected(const Byte* p) {
    return _mm256_shuffle_epi8(load2(p), _mm256_broadcastsi128_si256(byte_swap()));
}

struct Product2 {
    W lo, middle, hi;

    void add(const Product2& other) {
        lo ^= other.lo;
        middle ^= other.middle;
        hi ^= other.hi;
    }
};

Product2 multiply2(W a, W b) {
    return {
        _mm256_clmulepi64_epi128(a, b, 0x00),
        _mm256_clmulepi64_epi128(a ^ _mm256_shuffle_epi32(a, 0x4e),
                                 b ^ _mm256_shuffle_epi32(b, 0x4e), 0x00),
        _mm256_clmulepi64_epi128(a, b, 0x11)
    };
}

V fold(W x) { return _mm256_castsi256_si128(x) ^ _mm256_extracti128_si256(x, 1); }

// Absorbs count blocks, from 2 to stored_powers, with one reduction: block i
// is multiplied by H^(count - i). The stored powers are in the same order,
// so each pair of blocks loads its pair of powers directly.
V absorb(V value, const Block* powers, const Byte* data, unsigned count) noexcept {
    const auto* h = powers[stored_powers - count].data();
    auto sum = multiply2(load2_reflected(data) ^ _mm256_zextsi128_si256(value), load2(h));
    unsigned i = 2;
    for (; i + 2 <= count; i += 2)
        sum.add(multiply2(load2_reflected(data + 16 * i), load2(h + 16 * i)));
    Product total{fold(sum.lo), fold(sum.middle), fold(sum.hi)};
    if (i < count)
        total.add(multiply(load_reflected(data + 16 * i), load(h + 16 * i)));
    return reduce(total);
}

} // namespace

void vpclmul_hash(Block& state, const Block* powers, const Byte* data, std::size_t count) noexcept {
    // Single blocks such as the AAD and the lengths stay on the 128-bit path.
    if (count < 2) {
        pclmul_hash(state, powers, data, count);
        return;
    }
    auto value = load_reflected(state.data());
    for (; count >= stored_powers; count -= stored_powers, data += 16 * stored_powers)
        value = absorb(value, powers, data, stored_powers);
    if (count == 1)
        value =
            reduce(multiply(value ^ load_reflected(data), load(powers[stored_powers - 1].data())));
    else if (count)
        value = absorb(value, powers, data, static_cast<unsigned>(count));
    store_reflected(state.data(), value);
}

} // namespace mkv::detail
