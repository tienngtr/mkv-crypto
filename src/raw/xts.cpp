// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// XTS over the block cipher state, and the public mkv::raw::Xts class.
#include "raw/xts.hpp"

#include "arch/dispatch.hpp"
#include "common/bytes.hpp"
#include "common/storage.hpp"

#include <mkv/backend.hpp>
#include <mkv/raw/xts.hpp>

#include <algorithm>
#include <cstdint>
#include <cstring>

namespace mkv {
namespace detail {
namespace {

// Encrypts or decrypts blocks of in to out, block j with tweak * x^j, and
// leaves tweak multiplied by x^blocks. The batches XOR the tweaks while
// loading and storing their rows.
template <bool Encrypt>
void run(const BlockCipherState& data, Block& tweak, const Byte* in, Byte* out,
         std::size_t blocks) noexcept {
    const UnitTweaks tweaks{&tweak, blocks ? blocks : 1};
    if constexpr (Encrypt)
        encrypt_blocks(data, in, out, blocks, &tweaks);
    else
        decrypt_blocks(data, in, out, blocks, &tweaks);
}

// One data unit with its encrypted tweak t. Without a partial last block,
// every block takes the next tweak. A partial last block uses IEEE 1619's
// ciphertext stealing: with one of r bytes, encryption turns
// the last whole block P[m-1] into CC, whose first r bytes become the
// partial ciphertext C[m]; P[m] padded with the rest of CC then encrypts
// with the next tweak to C[m-1]. Decryption reverses that: C[m-1] decrypts
// with the later tweak to PP, whose first r bytes are P[m], and C[m] padded
// with the rest of PP decrypts with the earlier tweak to P[m-1].
template <bool Encrypt>
void unit(const BlockCipherState& data, Block t, std::span<const Byte> in,
          std::span<Byte> out) noexcept {
    const auto whole = in.size() / 16, partial = in.size() % 16;
    if (!partial) {
        run<Encrypt>(data, t, in.data(), out.data(), whole);
        secure_zero(&t, sizeof(t));
        return;
    }
    const auto last = 16 * (whole - 1);
    run<Encrypt>(data, t, in.data(), out.data(), whole - 1);
    auto later = t;
    double_tweak(later);
    Block first_pass, second_input;
    std::copy_n(in.data() + last + 16, partial, second_input.begin());
    run<Encrypt>(data, Encrypt ? t : later, in.data() + last, first_pass.data(), 1);
    std::copy(first_pass.begin() + partial, first_pass.end(), second_input.begin() + partial);
    std::copy_n(first_pass.begin(), partial, out.data() + last + 16);
    run<Encrypt>(data, Encrypt ? later : t, second_input.data(), out.data() + last, 1);
    secure_zero(&t, sizeof(t));
    secure_zero(&later, sizeof(later));
    secure_zero(&first_pass, sizeof(first_pass));
    secure_zero(&second_input, sizeof(second_input));
}

// Up to this many data units share one call of the tweak cipher's batch
// and of the data cipher's batches.
constexpr std::size_t units_per_call = 64;

template <bool Encrypt>
void units(const BlockCipherState& data, const CipherState& tweak_cipher,
           BlocksFunction tweak_blocks, std::uint64_t first_unit, std::size_t unit_size,
           std::span<const Byte> in, std::span<Byte> out) noexcept {
    Block tweaks[units_per_call];
    const auto count = in.size() / unit_size;
    for (std::size_t done = 0; done < count;) {
        const auto n = std::min(units_per_call, count - done);
        for (std::size_t k = 0; k < n; ++k) {
            tweaks[k] = Block{};
            const auto number = first_unit + done + k;
            for (unsigned i = 0; i < 8; ++i)
                tweaks[k][i] = static_cast<Byte>(number >> (8 * i));
        }
        if (tweak_blocks)
            tweak_blocks(tweak_cipher.keys.data(), tweaks[0].data(), tweaks[0].data(), n, nullptr);
        else
            for (std::size_t k = 0; k < n; ++k)
                tweaks[k] = tweak_cipher.engine.block(tweak_cipher.keys.data(), tweaks[k]);
        const auto from = in.subspan(done * unit_size, n * unit_size);
        const auto to = out.subspan(done * unit_size, n * unit_size);
        if (unit_size % 16 == 0) {
            // The batches run across unit boundaries.
            const UnitTweaks unit_tweaks{tweaks, unit_size / 16};
            if constexpr (Encrypt)
                encrypt_blocks(data, from.data(), to.data(), from.size() / 16, &unit_tweaks);
            else
                decrypt_blocks(data, from.data(), to.data(), from.size() / 16, &unit_tweaks);
        } else {
            for (std::size_t k = 0; k < n; ++k)
                unit<Encrypt>(data, tweaks[k], from.subspan(k * unit_size, unit_size),
                              to.subspan(k * unit_size, unit_size));
        }
        done += n;
    }
    secure_zero(tweaks, sizeof(tweaks));
}

} // namespace

void xts_encrypt(const BlockCipherState& data, const CipherState& tweak_cipher, const Block& tweak,
                 std::span<const Byte> in, std::span<Byte> out) noexcept {
    unit<true>(data, tweak_cipher.engine.block(tweak_cipher.keys.data(), tweak), in, out);
}

void xts_decrypt(const BlockCipherState& data, const CipherState& tweak_cipher, const Block& tweak,
                 std::span<const Byte> in, std::span<Byte> out) noexcept {
    unit<false>(data, tweak_cipher.engine.block(tweak_cipher.keys.data(), tweak), in, out);
}

void xts_encrypt_units(const BlockCipherState& data, const CipherState& tweak_cipher,
                       BlocksFunction tweak_blocks, std::uint64_t first_unit, std::size_t unit_size,
                       std::span<const Byte> in, std::span<Byte> out) noexcept {
    units<true>(data, tweak_cipher, tweak_blocks, first_unit, unit_size, in, out);
}

void xts_decrypt_units(const BlockCipherState& data, const CipherState& tweak_cipher,
                       BlocksFunction tweak_blocks, std::uint64_t first_unit, std::size_t unit_size,
                       std::span<const Byte> in, std::span<Byte> out) noexcept {
    units<false>(data, tweak_cipher, tweak_blocks, first_unit, unit_size, in, out);
}

} // namespace detail

namespace raw {
namespace {

using detail::state_of;

struct XtsState {
    detail::BlockCipherState data;
    detail::CipherState tweak;
    detail::BlocksFunction tweak_blocks;
    backend::Cipher cipher_backend;
};

bool valid(std::span<const Byte> in, std::span<const Byte> out) noexcept {
    return out.size() == in.size() && detail::xts_size_valid(in.size()) &&
           detail::same_or_disjoint(in, out);
}

bool valid_units(std::uint64_t first_unit, std::size_t unit_size, std::span<const Byte> in,
                 std::span<const Byte> out) noexcept {
    if (out.size() != in.size() || !detail::xts_size_valid(unit_size) ||
        in.size() % unit_size != 0 || !detail::same_or_disjoint(in, out))
        return false;
    const std::uint64_t units = in.size() / unit_size;
    return units == 0 || units - 1 <= ~std::uint64_t{0} - first_unit;
}

} // namespace

std::optional<Xts> Xts::create(std::span<const Byte> key) noexcept {
    return create(key, backend::Cipher::automatic);
}

std::optional<Xts> Xts::create(std::span<const Byte> key, backend::Cipher cipher) noexcept {
    const auto chosen = detail::arch::choose(cipher);
    if (key.size() != 64 || !chosen)
        return std::nullopt;
    const auto data_key = key.first<32>();
    const auto tweak_key = key.subspan<32, 32>();
    if (detail::equal_in_constant_time(data_key, tweak_key))
        return std::nullopt;
    std::optional<Xts> xts;
    xts.emplace(Passkey{});
    auto& state = detail::new_state<XtsState>(xts->storage_);
    state.cipher_backend = *chosen;
    detail::setup_block_cipher(*chosen, data_key, state.data);
    detail::setup_cipher(*chosen, tweak_key, state.tweak);
    state.tweak_blocks = detail::block_batch_function(*chosen);
    return xts;
}

Xts::Tweak Xts::data_unit_tweak(std::uint64_t n) noexcept {
    Tweak tweak{};
    for (unsigned i = 0; i < 8; ++i)
        tweak[i] = static_cast<Byte>(n >> (8 * i));
    return tweak;
}

Xts::Xts(const Xts& other) noexcept { std::memcpy(storage_, other.storage_, storage_size); }

Xts& Xts::operator=(const Xts& other) noexcept {
    if (this != &other)
        std::memcpy(storage_, other.storage_, storage_size);
    return *this;
}

Xts::~Xts() noexcept { detail::secure_zero(storage_, storage_size); }

backend::Cipher Xts::cipher() const noexcept { return state_of<XtsState>(storage_).cipher_backend; }

bool Xts::encrypt(std::span<const Byte, 16> tweak, std::span<const Byte> in,
                  std::span<Byte> out) const noexcept {
    if (!valid(in, out))
        return false;
    const auto& state = state_of<XtsState>(storage_);
    detail::xts_encrypt(state.data, state.tweak, detail::to_array(tweak), in, out);
    return true;
}

bool Xts::decrypt(std::span<const Byte, 16> tweak, std::span<const Byte> in,
                  std::span<Byte> out) const noexcept {
    if (!valid(in, out))
        return false;
    const auto& state = state_of<XtsState>(storage_);
    detail::xts_decrypt(state.data, state.tweak, detail::to_array(tweak), in, out);
    return true;
}

bool Xts::encrypt_units(std::uint64_t first_unit, std::size_t unit_size, std::span<const Byte> in,
                        std::span<Byte> out) const noexcept {
    if (!valid_units(first_unit, unit_size, in, out))
        return false;
    const auto& state = state_of<XtsState>(storage_);
    detail::xts_encrypt_units(state.data, state.tweak, state.tweak_blocks, first_unit, unit_size,
                              in, out);
    return true;
}

bool Xts::decrypt_units(std::uint64_t first_unit, std::size_t unit_size, std::span<const Byte> in,
                        std::span<Byte> out) const noexcept {
    if (!valid_units(first_unit, unit_size, in, out))
        return false;
    const auto& state = state_of<XtsState>(storage_);
    detail::xts_decrypt_units(state.data, state.tweak, state.tweak_blocks, first_unit, unit_size,
                              in, out);
    return true;
}

bool Xts::encrypt_units_in_place(std::uint64_t first_unit, std::size_t unit_size,
                                 std::span<Byte> data) const noexcept {
    return encrypt_units(first_unit, unit_size, data, data);
}

bool Xts::decrypt_units_in_place(std::uint64_t first_unit, std::size_t unit_size,
                                 std::span<Byte> data) const noexcept {
    return decrypt_units(first_unit, unit_size, data, data);
}

bool Xts::encrypt_in_place(std::span<const Byte, 16> tweak, std::span<Byte> data) const noexcept {
    return encrypt(tweak, data, data);
}

bool Xts::decrypt_in_place(std::span<const Byte, 16> tweak, std::span<Byte> data) const noexcept {
    return decrypt(tweak, data, data);
}

} // namespace raw
} // namespace mkv
