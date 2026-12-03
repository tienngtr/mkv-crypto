// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The public mkv::raw::Ecb class: independent blocks over the cipher engine
// and the inverse cipher.
#include "arch/dispatch.hpp"
#include "common/bytes.hpp"
#include "common/storage.hpp"
#include "engine/engine.hpp"

#include <mkv/backend.hpp>
#include <mkv/raw/ecb.hpp>

#include <cstring>

namespace mkv::raw {

namespace {

using detail::state_of;

struct EcbState {
    detail::BlockCipherState cipher;
    backend::Cipher cipher_backend;
};

void initialize(EcbState& state, std::span<const Byte, 32> key, backend::Cipher cipher) noexcept {
    state = EcbState{};
    state.cipher_backend = cipher;
    detail::setup_block_cipher(cipher, key, state.cipher);
}

bool valid(std::span<const Byte> in, std::span<const Byte> out) noexcept {
    return out.size() == in.size() && in.size() % 16 == 0 && detail::same_or_disjoint(in, out);
}

} // namespace

Ecb::Ecb(std::span<const Byte, 32> key) noexcept {
    initialize(detail::new_state<EcbState>(storage_), key, detail::arch::best_cipher());
}

std::optional<Ecb> Ecb::create(std::span<const Byte> key) noexcept {
    return create(key, backend::Cipher::automatic);
}

std::optional<Ecb> Ecb::create(std::span<const Byte> key_bytes, backend::Cipher cipher) noexcept {
    const auto key = detail::key256(key_bytes);
    const auto chosen = detail::arch::choose(cipher);
    if (!key || !chosen)
        return std::nullopt;
    std::optional<Ecb> ecb;
    ecb.emplace(Passkey{});
    initialize(detail::new_state<EcbState>(ecb->storage_), *key, *chosen);
    return ecb;
}

Ecb::Ecb(const Ecb& other) noexcept { std::memcpy(storage_, other.storage_, storage_size); }

Ecb& Ecb::operator=(const Ecb& other) noexcept {
    if (this != &other)
        std::memcpy(storage_, other.storage_, storage_size);
    return *this;
}

Ecb::~Ecb() noexcept { detail::secure_zero(storage_, storage_size); }

backend::Cipher Ecb::cipher() const noexcept { return state_of<EcbState>(storage_).cipher_backend; }

bool Ecb::encrypt(std::span<const Byte> in, std::span<Byte> out) const noexcept {
    if (!valid(in, out))
        return false;
    detail::encrypt_blocks(state_of<EcbState>(storage_).cipher, in.data(), out.data(),
                           in.size() / 16);
    return true;
}

bool Ecb::decrypt(std::span<const Byte> in, std::span<Byte> out) const noexcept {
    if (!valid(in, out))
        return false;
    detail::decrypt_blocks(state_of<EcbState>(storage_).cipher, in.data(), out.data(),
                           in.size() / 16);
    return true;
}

bool Ecb::encrypt_in_place(std::span<Byte> data) const noexcept { return encrypt(data, data); }

bool Ecb::decrypt_in_place(std::span<Byte> data) const noexcept { return decrypt(data, data); }

} // namespace mkv::raw
