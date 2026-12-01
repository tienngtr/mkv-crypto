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

std::uint64_t load_little_endian(const Byte* bytes) noexcept {
    std::uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= std::uint64_t{bytes[i]} << (8 * i);
    return value;
}

void store_little_endian(std::uint64_t value, Byte* bytes) noexcept {
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = static_cast<Byte>(value >> (8 * i));
}

// Multiplies the tweak by x in GF(2^128) with IEEE 1619's byte order, in
// which byte 0 holds the lowest coefficients: a one-bit shift of the
// 128-bit little-endian value, with x^128 = x^7 + x^2 + x + 1 (0x87) folded
// into the low byte.
void double_tweak(Block& tweak) noexcept {
    const auto low = load_little_endian(tweak.data());
    const auto high = load_little_endian(tweak.data() + 8);
    store_little_endian(low << 1 ^ (0x87u & (0u - (high >> 63))), tweak.data());
    store_little_endian(high << 1 | low >> 63, tweak.data() + 8);
}

// Blocks per call of the block batches: the widest SIMD batch.
constexpr std::size_t chunk_blocks = max_batch_width;

// Encrypts or decrypts blocks of in to out, block j with tweak * x^j, and
// leaves tweak multiplied by x^blocks. The tweaked inputs are collected in
// a buffer so that the cipher sees whole batches.
template <bool Encrypt>
void run(const BlockCipherState& data, Block& tweak, const Byte* in, Byte* out,
         std::size_t blocks) noexcept {
    alignas(64) Byte buffer[16 * chunk_blocks];
    Block tweaks[chunk_blocks];
    std::size_t used = 0;
    while (blocks) {
        const auto count = std::min(blocks, chunk_blocks);
        for (std::size_t i = 0; i < count; ++i) {
            tweaks[i] = tweak;
            xor_bytes(buffer + 16 * i, in + 16 * i, tweak.data(), 16);
            double_tweak(tweak);
        }
        if constexpr (Encrypt)
            encrypt_blocks(data, buffer, buffer, count);
        else
            decrypt_blocks(data, buffer, buffer, count);
        for (std::size_t i = 0; i < count; ++i)
            xor_bytes(out + 16 * i, buffer + 16 * i, tweaks[i].data(), 16);
        used = std::max(used, count);
        in += 16 * count;
        out += 16 * count;
        blocks -= count;
    }
    secure_zero(buffer, 16 * used);
    secure_zero(tweaks, sizeof(Block) * used);
}

} // namespace

// Without a partial last block, every block takes the next tweak. With one
// of r bytes, the last whole block P[m-1] encrypts to CC, whose first r
// bytes become the partial ciphertext C[m]; P[m] padded with the rest of CC
// then encrypts with the next tweak to C[m-1].
void xts_encrypt(const BlockCipherState& data, const CipherState& tweak_cipher, const Block& tweak,
                 std::span<const Byte> in, std::span<Byte> out) noexcept {
    auto t = tweak_cipher.engine.block(tweak_cipher.keys.data(), tweak);
    const auto whole = in.size() / 16, partial = in.size() % 16;
    if (!partial) {
        run<true>(data, t, in.data(), out.data(), whole);
        secure_zero(&t, sizeof(t));
        return;
    }
    const auto last = 16 * (whole - 1);
    run<true>(data, t, in.data(), out.data(), whole - 1);
    Block cc, pp;
    run<true>(data, t, in.data() + last, cc.data(), 1);
    std::copy_n(in.data() + last + 16, partial, pp.begin());
    std::copy(cc.begin() + partial, cc.end(), pp.begin() + partial);
    std::copy_n(cc.begin(), partial, out.data() + last + 16);
    run<true>(data, t, pp.data(), out.data() + last, 1);
    secure_zero(&t, sizeof(t));
    secure_zero(&cc, sizeof(cc));
    secure_zero(&pp, sizeof(pp));
}

// The reverse: C[m-1] decrypts with the tweak after the one it would
// otherwise take, to PP, whose first r bytes are P[m]; C[m] padded with the
// rest of PP decrypts with the earlier tweak to P[m-1].
void xts_decrypt(const BlockCipherState& data, const CipherState& tweak_cipher, const Block& tweak,
                 std::span<const Byte> in, std::span<Byte> out) noexcept {
    auto t = tweak_cipher.engine.block(tweak_cipher.keys.data(), tweak);
    const auto whole = in.size() / 16, partial = in.size() % 16;
    if (!partial) {
        run<false>(data, t, in.data(), out.data(), whole);
        secure_zero(&t, sizeof(t));
        return;
    }
    const auto last = 16 * (whole - 1);
    run<false>(data, t, in.data(), out.data(), whole - 1);
    auto later = t;
    double_tweak(later);
    Block cc, pp;
    std::copy_n(in.data() + last + 16, partial, cc.begin());
    run<false>(data, later, in.data() + last, pp.data(), 1);
    std::copy(pp.begin() + partial, pp.end(), cc.begin() + partial);
    std::copy_n(pp.begin(), partial, out.data() + last + 16);
    run<false>(data, t, cc.data(), out.data() + last, 1);
    secure_zero(&t, sizeof(t));
    secure_zero(&later, sizeof(later));
    secure_zero(&cc, sizeof(cc));
    secure_zero(&pp, sizeof(pp));
}

} // namespace detail

namespace raw {
namespace {

using detail::state_of;

struct XtsState {
    detail::BlockCipherState data;
    detail::CipherState tweak;
    backend::Cipher cipher_backend;
};

bool valid(std::span<const Byte> in, std::span<const Byte> out) noexcept {
    return out.size() == in.size() && detail::xts_size_valid(in.size()) &&
           detail::same_or_disjoint(in, out);
}

} // namespace

std::optional<Xts> Xts::create(const Key& key) noexcept {
    return create(key, backend::Cipher::automatic);
}

std::optional<Xts> Xts::create(const Key& key, backend::Cipher cipher) noexcept {
    const auto chosen = detail::arch::choose(cipher);
    const auto halves = std::span<const Byte>(key);
    if (!chosen || detail::equal_in_constant_time(halves.first(32), halves.last(32)))
        return std::nullopt;
    Key256 data_key, tweak_key;
    std::copy_n(key.begin(), 32, data_key.begin());
    std::copy_n(key.begin() + 32, 32, tweak_key.begin());
    std::optional<Xts> xts;
    xts.emplace(Passkey{});
    auto& state = detail::new_state<XtsState>(xts->storage_);
    state.cipher_backend = *chosen;
    detail::setup_block_cipher(*chosen, data_key, state.data);
    detail::setup_cipher(*chosen, tweak_key, state.tweak);
    detail::secure_zero(data_key.data(), data_key.size());
    detail::secure_zero(tweak_key.data(), tweak_key.size());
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

bool Xts::encrypt(const Tweak& tweak, std::span<const Byte> in,
                  std::span<Byte> out) const noexcept {
    if (!valid(in, out))
        return false;
    const auto& state = state_of<XtsState>(storage_);
    detail::xts_encrypt(state.data, state.tweak, tweak, in, out);
    return true;
}

bool Xts::decrypt(const Tweak& tweak, std::span<const Byte> in,
                  std::span<Byte> out) const noexcept {
    if (!valid(in, out))
        return false;
    const auto& state = state_of<XtsState>(storage_);
    detail::xts_decrypt(state.data, state.tweak, tweak, in, out);
    return true;
}

bool Xts::encrypt_in_place(const Tweak& tweak, std::span<Byte> data) const noexcept {
    return encrypt(tweak, data, data);
}

bool Xts::decrypt_in_place(const Tweak& tweak, std::span<Byte> data) const noexcept {
    return decrypt(tweak, data, data);
}

} // namespace raw
} // namespace mkv
