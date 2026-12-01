// SPDX-License-Identifier: MIT
// The public mkv::Gcm class over gcm::State.
#include "arch/dispatch.hpp"
#include "common/storage.hpp"
#include "gcm/state.hpp"

#include <cstring>

namespace mkv {

using detail::state_of;
using detail::gcm::State;

Gcm::Gcm(const Key256& key) noexcept {
    detail::gcm::initialize(detail::new_state<State>(storage_), key, detail::arch::best_cipher(),
                            detail::arch::best_ghash());
}

std::optional<Gcm> Gcm::create(const Key256& key, backend::Cipher cipher,
                               backend::Ghash ghash) noexcept {
    const auto chosen_cipher = detail::arch::choose(cipher);
    const auto chosen_ghash = detail::arch::choose(ghash);
    if (!chosen_cipher || !chosen_ghash)
        return std::nullopt;
    // Built in place: a temporary would cost a copy and a wipe of the key
    // context.
    std::optional<Gcm> gcm;
    gcm.emplace(Passkey{});
    detail::gcm::initialize(detail::new_state<State>(gcm->storage_), key, *chosen_cipher,
                            *chosen_ghash);
    return gcm;
}

Gcm::Gcm(const Gcm& other) noexcept { std::memcpy(storage_, other.storage_, storage_size); }

Gcm& Gcm::operator=(const Gcm& other) noexcept {
    if (this != &other)
        std::memcpy(storage_, other.storage_, storage_size);
    return *this;
}

Gcm::~Gcm() noexcept { detail::secure_zero(storage_, storage_size); }

backend::Cipher Gcm::cipher() const noexcept { return state_of<State>(storage_).cipher_backend; }

backend::Ghash Gcm::ghash() const noexcept { return state_of<State>(storage_).ghash_backend; }

std::optional<Gcm::Tag> Gcm::seal(const Nonce& nonce, std::span<const Byte> plaintext,
                                  std::span<Byte> ciphertext,
                                  std::span<const Byte> aad) const noexcept {
    return detail::gcm::seal(state_of<State>(storage_), nonce, plaintext, ciphertext, aad);
}

std::optional<Gcm::Tag> Gcm::seal_in_place(const Nonce& nonce, std::span<Byte> data,
                                           std::span<const Byte> aad) const noexcept {
    return seal(nonce, data, data, aad);
}

bool Gcm::open(const Nonce& nonce, std::span<const Byte> ciphertext, const Tag& tag,
               std::span<Byte> plaintext, std::span<const Byte> aad) const noexcept {
    return detail::gcm::open(state_of<State>(storage_), nonce, ciphertext, tag, plaintext, aad);
}

bool Gcm::open_in_place(const Nonce& nonce, std::span<Byte> data, const Tag& tag,
                        std::span<const Byte> aad) const noexcept {
    return open(nonce, data, tag, data, aad);
}

std::size_t Gcm::seal_many(std::span<SealRequest> requests) const noexcept {
    return detail::gcm::seal_many(state_of<State>(storage_), requests);
}

std::size_t Gcm::open_many(std::span<OpenRequest> requests) const noexcept {
    return detail::gcm::open_many(state_of<State>(storage_), requests);
}

} // namespace mkv
