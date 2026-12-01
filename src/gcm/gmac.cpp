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

Gmac::Gmac(const Key256& key) noexcept {
    detail::gcm::initialize(detail::new_state<State>(storage_), key, detail::arch::best_cipher(),
                            detail::arch::best_ghash());
}

std::optional<Gmac> Gmac::create(const Key256& key, backend::Cipher cipher,
                                 backend::Ghash ghash) noexcept {
    const auto chosen_cipher = detail::arch::choose(cipher);
    const auto chosen_ghash = detail::arch::choose(ghash);
    if (!chosen_cipher || !chosen_ghash)
        return std::nullopt;
    std::optional<Gmac> gmac;
    gmac.emplace(Passkey{});
    detail::gcm::initialize(detail::new_state<State>(gmac->storage_), key, *chosen_cipher,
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

Gmac::Tag Gmac::compute(const Nonce& nonce, std::span<const Byte> data) const noexcept {
    return detail::gcm::gmac(state_of<State>(storage_), nonce, data);
}

bool Gmac::verify(const Nonce& nonce, std::span<const Byte> data, const Tag& tag) const noexcept {
    return detail::tags_equal(compute(nonce, data), tag);
}

} // namespace mkv
