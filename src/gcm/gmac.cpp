// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The public mkv::Gmac class over gcm::State: GCM's tag of AAD alone.
#include "arch/dispatch.hpp"
#include "common/storage.hpp"
#include "gcm/state.hpp"

#include <mkv/gmac.hpp>

#include <cstring>

namespace mkv {

using detail::state_of;
using detail::gcm::State;

Gmac::Gmac(std::span<const Byte, 32> key) noexcept {
    detail::gcm::initialize(detail::new_state<State>(storage_), key, detail::arch::best_cipher(),
                            detail::arch::best_ghash());
}

std::optional<Gmac> Gmac::create(std::span<const Byte> key) noexcept {
    return create(key, backend::Cipher::automatic, backend::Ghash::automatic);
}

std::optional<Gmac> Gmac::create(std::span<const Byte> key_bytes, backend::Cipher cipher,
                                 backend::Ghash ghash) noexcept {
    const auto key = detail::key256(key_bytes);
    const auto chosen_cipher = detail::arch::choose(cipher);
    const auto chosen_ghash = detail::arch::choose(ghash);
    if (!key || !chosen_cipher || !chosen_ghash)
        return std::nullopt;
    std::optional<Gmac> gmac;
    gmac.emplace(Passkey{});
    detail::gcm::initialize(detail::new_state<State>(gmac->storage_), *key, *chosen_cipher,
                            *chosen_ghash);
    return gmac;
}

Gmac::Gmac(const Gmac& other) noexcept { std::memcpy(storage_, other.storage_, storage_size); }

Gmac& Gmac::operator=(const Gmac& other) noexcept {
    if (this != &other)
        std::memcpy(storage_, other.storage_, storage_size);
    return *this;
}

Gmac::~Gmac() noexcept { detail::secure_zero(storage_, storage_size); }

backend::Cipher Gmac::cipher() const noexcept { return state_of<State>(storage_).cipher_backend; }

backend::Ghash Gmac::ghash() const noexcept { return state_of<State>(storage_).ghash_backend; }

Gmac::Tag Gmac::compute(std::span<const Byte, 12> nonce,
                        std::span<const Byte> data) const noexcept {
    return detail::gcm::gmac(state_of<State>(storage_), detail::to_array(nonce), data);
}

bool Gmac::verify(std::span<const Byte, 12> nonce, std::span<const Byte> data,
                  std::span<const Byte, 16> tag) const noexcept {
    return detail::tags_equal(compute(nonce, data), detail::to_array(tag));
}

} // namespace mkv
