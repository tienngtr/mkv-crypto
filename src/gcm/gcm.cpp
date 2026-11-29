// SPDX-License-Identifier: MIT
#include "arch/dispatch.hpp"
#include "common/compiler.hpp"
#include "gcm/state.hpp"

#include <algorithm>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <type_traits>

namespace mkv {
namespace detail {
namespace {

void encode_length(Byte* out, std::uint64_t bits) noexcept { store_be64(out, bits); }

// Exactly in-place or disjoint. std::less gives a total order on pointers.
bool same_or_disjoint(const Byte* in, const Byte* out, std::size_t size) noexcept {
    if (size == 0 || in == out)
        return true;
    const std::less<const Byte*> before;
    return !before(in, out + size) || !before(out, in + size);
}

bool tags_equal(const Block& expected, const Gcm::Tag& received) noexcept {
    unsigned difference = 0;
    for (std::size_t i = 0; i < expected.size(); ++i)
        difference |= expected[i] ^ received[i];
    // Require the complete reduction before using the authentication result.
    return value_barrier(difference) == 0;
}

void ctr(const GcmState& state, const Iv96& nonce, CtrRun run) noexcept {
    if (state.ctr)
        state.ctr(state, nonce, run);
    auto [in, out, size, counter, tag_mask] = run;
    if (tag_mask)
        *tag_mask = state.block(state.keys.data(), counter_block(nonce, 1));
    while (size) {
        const auto stream = state.block(state.keys.data(), counter_block(nonce, counter++));
        const auto chunk = std::min(size, stream.size());
        for (std::size_t i = 0; i < chunk; ++i)
            out[i] = in[i] ^ stream[i];
        in += chunk;
        out += chunk;
        size -= chunk;
    }
}

void initialize(GcmState& state, const Key256& key, backend::Cipher cipher,
                backend::Ghash ghash) noexcept {
    state = GcmState{};
    state.cipher = cipher;
    state.ghash_backend = ghash;
    state.block = portable_block;
    state.ghash = portable_ghash;
    if (cipher == backend::Cipher::portable)
        expand(key, state.keys.data(), portable_twice);
    else
        arch::setup_cipher(state, key);
    state.powers[0] = state.block(state.keys.data(), Block{});
    if (ghash != backend::Ghash::portable)
        arch::setup_ghash(state);
}
} // namespace

bool gcm_lengths_valid(std::uint64_t aad_size, std::uint64_t size) noexcept {
    constexpr std::uint64_t max_payload = (std::uint64_t{0xffffffff} - 1) * 16;
    constexpr std::uint64_t max_aad = std::numeric_limits<std::uint64_t>::max() / 8;
    return size <= max_payload && aad_size <= max_aad;
}

Block gcm_authenticate(const GcmState& state, std::span<const Byte> aad, const Byte* data,
                       std::size_t size) noexcept {
    Block value{};
    auto padded = [&](const Byte* bytes, std::size_t length) {
        if (length >= 16)
            state.ghash(value, state.powers.data(), bytes, length / 16);
        if (auto tail = length % 16) {
            Block last{};
            std::memcpy(last.data(), bytes + length - tail, tail);
            state.ghash(value, state.powers.data(), last.data(), 1);
        }
    };
    padded(aad.data(), aad.size());
    padded(data, size);
    Block lengths;
    encode_length(lengths.data(), std::uint64_t(aad.size()) * 8);
    encode_length(lengths.data() + 8, std::uint64_t(size) * 8);
    state.ghash(value, state.powers.data(), lengths.data(), 1);
    return value;
}
} // namespace detail

namespace {
const detail::GcmState& state_of(const std::byte* storage) noexcept {
    return *std::launder(reinterpret_cast<const detail::GcmState*>(storage));
}
} // namespace

Gcm::Gcm(const Key256& key) noexcept {
    static_assert(sizeof(detail::GcmState) <= storage_size);
    static_assert(alignof(detail::GcmState) <= alignof(Gcm));
    static_assert(std::is_trivially_copyable_v<detail::GcmState>);
    auto& state = *std::construct_at(reinterpret_cast<detail::GcmState*>(storage_));
    detail::initialize(state, key, detail::arch::best_cipher(), detail::arch::best_ghash());
}

std::optional<Gcm> Gcm::create(const Key256& key, backend::Cipher cipher,
                               backend::Ghash ghash) noexcept {
    if (cipher == backend::Cipher::automatic)
        cipher = detail::arch::best_cipher();
    if (ghash == backend::Ghash::automatic)
        ghash = detail::arch::best_ghash();
    if (!backend::available(cipher) || !backend::available(ghash))
        return std::nullopt;
    std::optional<Gcm> gcm;
    gcm.emplace(Passkey{});
    auto& state = *std::construct_at(reinterpret_cast<detail::GcmState*>(gcm->storage_));
    detail::initialize(state, key, cipher, ghash);
    return gcm;
}

Gcm::Gcm(const Gcm& other) noexcept { std::memcpy(storage_, other.storage_, storage_size); }

Gcm& Gcm::operator=(const Gcm& other) noexcept {
    if (this != &other)
        std::memcpy(storage_, other.storage_, storage_size);
    return *this;
}

Gcm::~Gcm() noexcept { detail::secure_zero(storage_, storage_size); }

backend::Cipher Gcm::cipher() const noexcept { return state_of(storage_).cipher; }
backend::Ghash Gcm::ghash() const noexcept { return state_of(storage_).ghash_backend; }

std::optional<Gcm::Tag> Gcm::seal(const Nonce& nonce, std::span<const Byte> plaintext,
                                  std::span<Byte> ciphertext,
                                  std::span<const Byte> aad) const noexcept {
    const auto size = plaintext.size();
    if (ciphertext.size() != size || !detail::gcm_lengths_valid(aad.size(), size) ||
        !detail::same_or_disjoint(plaintext.data(), ciphertext.data(), size))
        return std::nullopt;
    const auto& state = state_of(storage_);
    Block mask;
    detail::ctr(state, nonce, {plaintext.data(), ciphertext.data(), size, 2, &mask});
    return detail::xor_block(detail::gcm_authenticate(state, aad, ciphertext.data(), size), mask);
}

std::optional<Gcm::Tag> Gcm::seal_in_place(const Nonce& nonce, std::span<Byte> data,
                                           std::span<const Byte> aad) const noexcept {
    return seal(nonce, data, data, aad);
}

bool Gcm::open(const Nonce& nonce, std::span<const Byte> ciphertext, std::span<Byte> plaintext,
               const Tag& tag, std::span<const Byte> aad) const noexcept {
    const auto size = ciphertext.size();
    if (plaintext.size() != size || !detail::gcm_lengths_valid(aad.size(), size) ||
        !detail::same_or_disjoint(ciphertext.data(), plaintext.data(), size))
        return false;
    const auto& state = state_of(storage_);
    if (state.open) {
        const auto result =
            state.open(state, nonce, aad, ciphertext.data(), plaintext.data(), size, tag);
        if (result != detail::OpenResult::not_handled)
            return result == detail::OpenResult::accepted;
    }
    const auto expected =
        detail::xor_block(detail::gcm_authenticate(state, aad, ciphertext.data(), size),
                          state.block(state.keys.data(), detail::counter_block(nonce, 1)));
    if (!detail::tags_equal(expected, tag))
        return false;
    detail::ctr(state, nonce, {ciphertext.data(), plaintext.data(), size, 2, nullptr});
    return true;
}

bool Gcm::open_in_place(const Nonce& nonce, std::span<Byte> data, const Tag& tag,
                        std::span<const Byte> aad) const noexcept {
    return open(nonce, data, data, tag, aad);
}
} // namespace mkv
