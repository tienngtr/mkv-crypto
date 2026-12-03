// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The public mkv::raw::Ctr class: CTR keystream over the cipher engine.
#include "engine/ctr.hpp"

#include "arch/dispatch.hpp"
#include "common/bytes.hpp"
#include "common/storage.hpp"

#include <mkv/backend.hpp>
#include <mkv/raw/ctr.hpp>

#include <cstdint>
#include <cstring>

namespace mkv::raw {

namespace {

using detail::state_of;

struct CtrState {
    detail::CipherState cipher;
    backend::Cipher cipher_backend;
};

void initialize(CtrState& state, std::span<const Byte, 32> key, backend::Cipher cipher) noexcept {
    state = CtrState{};
    state.cipher_backend = cipher;
    detail::setup_cipher(cipher, key, state.cipher);
}

// Whether the blocks of size bytes from counter on stay within 2^32 - 1.
bool counters_suffice(std::uint32_t counter, std::size_t size) noexcept {
    return (std::uint64_t{size} + 15) / 16 <= (std::uint64_t{1} << 32) - counter;
}

} // namespace

Ctr::Ctr(std::span<const Byte, 32> key) noexcept {
    initialize(detail::new_state<CtrState>(storage_), key, detail::arch::best_cipher());
}

std::optional<Ctr> Ctr::create(std::span<const Byte> key) noexcept {
    return create(key, backend::Cipher::automatic);
}

std::optional<Ctr> Ctr::create(std::span<const Byte> key_bytes, backend::Cipher cipher) noexcept {
    const auto key = detail::key256(key_bytes);
    const auto chosen = detail::arch::choose(cipher);
    if (!key || !chosen)
        return std::nullopt;
    std::optional<Ctr> ctr;
    ctr.emplace(Passkey{});
    initialize(detail::new_state<CtrState>(ctr->storage_), *key, *chosen);
    return ctr;
}

Ctr::Ctr(const Ctr& other) noexcept { std::memcpy(storage_, other.storage_, storage_size); }

Ctr& Ctr::operator=(const Ctr& other) noexcept {
    if (this != &other)
        std::memcpy(storage_, other.storage_, storage_size);
    return *this;
}

Ctr::~Ctr() noexcept { detail::secure_zero(storage_, storage_size); }

backend::Cipher Ctr::cipher() const noexcept { return state_of<CtrState>(storage_).cipher_backend; }

bool Ctr::apply_keystream(std::span<const Byte, 12> nonce, std::uint32_t counter,
                          std::span<const Byte> in, std::span<Byte> out) const noexcept {
    if (out.size() != in.size() || !detail::same_or_disjoint(in, out) ||
        !counters_suffice(counter, in.size()))
        return false;
    detail::ctr(state_of<CtrState>(storage_).cipher, detail::to_array(nonce), counter, out,
                in.data(), nullptr);
    return true;
}

bool Ctr::apply_keystream_in_place(std::span<const Byte, 12> nonce, std::uint32_t counter,
                                   std::span<Byte> data) const noexcept {
    return apply_keystream(nonce, counter, data, data);
}

} // namespace mkv::raw
