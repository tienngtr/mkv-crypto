// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include "arch/x86/pclmul_common.hpp"

namespace mkv::detail {

using namespace clmul;

namespace {

// Absorbs count blocks, from 1 to stored_powers, with one reduction: block i
// is multiplied by H^(count - i).
V absorb(V value, const Block* powers, const Byte* data, unsigned count) noexcept {
    const auto* h = powers + stored_powers - count;
    auto sum = multiply(value ^ load_reflected(data), load(h[0].data()));
    for (unsigned i = 1; i < count; ++i)
        sum.add(multiply(load_reflected(data + 16 * i), load(h[i].data())));
    return reduce(sum);
}

} // namespace

void pclmul_powers(Block* powers) noexcept {
    const auto h = key_power(load_reflected(powers[0].data()));
    auto power = h;
    for (unsigned k = 1; k <= stored_powers; ++k) {
        store(powers[stored_powers - k].data(), power);
        if (k != stored_powers)
            power = reduce(multiply(power, h));
    }
}

void pclmul_hash(Block& state, const Block* powers, const Byte* data, std::size_t count) noexcept {
    auto value = load_reflected(state.data());
    for (; count >= stored_powers; count -= stored_powers, data += 16 * stored_powers)
        value = absorb(value, powers, data, stored_powers);
    if (count)
        value = absorb(value, powers, data, static_cast<unsigned>(count));
    store_reflected(state.data(), value);
}

} // namespace mkv::detail
