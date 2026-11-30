// SPDX-License-Identifier: MIT
// The public mkv::Gcm class over gcm::State.
#include "arch/dispatch.hpp"
#include "gcm/state.hpp"

#include <cstring>
#include <memory>
#include <new>
#include <type_traits>

namespace mkv {

namespace {

const detail::gcm::State& state_of(const std::byte* storage) noexcept {
    return *std::launder(reinterpret_cast<const detail::gcm::State*>(storage));
}

detail::gcm::State& new_state(std::byte* storage) noexcept {
    static_assert(sizeof(detail::gcm::State) <= sizeof(Gcm));
    static_assert(alignof(detail::gcm::State) <= alignof(Gcm));
    static_assert(std::is_trivially_copyable_v<detail::gcm::State>);
    return *std::construct_at(reinterpret_cast<detail::gcm::State*>(storage));
}

} // namespace

Gcm::Gcm(const Key256& key) noexcept {
    detail::gcm::initialize(new_state(storage_), key, detail::arch::best_cipher(),
                            detail::arch::best_ghash());
}

std::optional<Gcm> Gcm::create(const Key256& key, backend::Cipher cipher,
                               backend::Ghash ghash) noexcept {
    if (cipher == backend::Cipher::automatic)
        cipher = detail::arch::best_cipher();
    if (ghash == backend::Ghash::automatic)
        ghash = detail::arch::best_ghash();
    if (!backend::available(cipher) || !backend::available(ghash))
        return std::nullopt;
    // Built in place: a temporary would cost a copy and a wipe of the key
    // context.
    std::optional<Gcm> gcm;
    gcm.emplace(Passkey{});
    detail::gcm::initialize(new_state(gcm->storage_), key, cipher, ghash);
    return gcm;
}

Gcm::Gcm(const Gcm& other) noexcept { std::memcpy(storage_, other.storage_, storage_size); }

Gcm& Gcm::operator=(const Gcm& other) noexcept {
    if (this != &other)
        std::memcpy(storage_, other.storage_, storage_size);
    return *this;
}

Gcm::~Gcm() noexcept { detail::secure_zero(storage_, storage_size); }

backend::Cipher Gcm::cipher() const noexcept { return state_of(storage_).cipher_backend; }

backend::Ghash Gcm::ghash() const noexcept { return state_of(storage_).ghash_backend; }

std::optional<Gcm::Tag> Gcm::seal(const Nonce& nonce, std::span<const Byte> plaintext,
                                  std::span<Byte> ciphertext,
                                  std::span<const Byte> aad) const noexcept {
    return detail::gcm::seal(state_of(storage_), nonce, plaintext, ciphertext, aad);
}

std::optional<Gcm::Tag> Gcm::seal_in_place(const Nonce& nonce, std::span<Byte> data,
                                           std::span<const Byte> aad) const noexcept {
    return seal(nonce, data, data, aad);
}

bool Gcm::open(const Nonce& nonce, std::span<const Byte> ciphertext, std::span<Byte> plaintext,
               const Tag& tag, std::span<const Byte> aad) const noexcept {
    return detail::gcm::open(state_of(storage_), nonce, ciphertext, plaintext, tag, aad);
}

bool Gcm::open_in_place(const Nonce& nonce, std::span<Byte> data, const Tag& tag,
                        std::span<const Byte> aad) const noexcept {
    return open(nonce, data, data, tag, aad);
}

std::size_t Gcm::seal_many(std::span<SealRequest> requests) const noexcept {
    return detail::gcm::seal_many(state_of(storage_), requests);
}

std::size_t Gcm::open_many(std::span<OpenRequest> requests) const noexcept {
    return detail::gcm::open_many(state_of(storage_), requests);
}

} // namespace mkv
