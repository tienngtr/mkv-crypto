// SPDX-License-Identifier: MIT
// Sealing and opening one packet, and GMAC.
#include "arch/dispatch.hpp"
#include "common/bytes.hpp"
#include "engine/ctr.hpp"
#include "gcm/state.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace mkv::detail::gcm {

namespace {

Block tag_mask(const State& state, const Iv96& nonce) noexcept {
    return state.cipher.engine.block(state.cipher.keys.data(), counter_block(nonce, 1));
}

enum class OpenResult : std::uint8_t { not_applicable, authentic, forged };

// Opens with the engine's FastOpen path, or returns not_applicable if it does
// not apply. The default build takes E(J0) and the first width - 1 payload
// keystream blocks from one batch, which speeds up valid packets and adds
// work to rejection. MKV_GCM_FAST_REJECT verifies with a separate E(J0) and
// generates no payload keystream before authentication succeeds.
MKV_INLINE OpenResult fast_open(const State& state, const Iv96& nonce, std::span<const Byte> aad,
                                std::span<const Byte> ciphertext, std::span<Byte> plaintext,
                                const Gcm::Tag& tag) noexcept {
    const auto& engine = state.cipher.engine;
    const auto* path = engine.wide;
    const auto size = ciphertext.size();
    if (!engine.fast_open || size < 16 * std::size_t(path->width / 2) ||
        size < engine.fast_open_min_bytes ||
        (engine.fast_open_max_bytes && size > engine.fast_open_max_bytes))
        return OpenResult::not_applicable;
    const auto* keys = state.cipher.keys.data();
    const auto hash = authenticate(state, aad, ciphertext);
#ifdef MKV_GCM_FAST_REJECT
    // A forged packet costs only GHASH and one block in this build.
    if (!tags_equal(xor_block(hash, tag_mask(state, nonce)), tag))
        return OpenResult::forged;
#endif
    WideContext context;
    path->wide_keys(keys, context.keys.data());
    context.prefix = engine.prefix(keys, nonce);
    const auto run = [&](std::uint32_t counter, Byte* out, const Byte* in) {
        path->run(context.keys.data(), context.prefix, counter, out, in);
    };
    const std::size_t batch_bytes = 16 * std::size_t(path->width);
    alignas(64) std::array<Byte, 16 * max_batch_width> stream;
#ifdef MKV_GCM_FAST_REJECT
    constexpr bool good = true;
    const std::size_t first = 0;
    std::uint32_t counter = payload_counter;
#else
    run(1, stream.data(), nullptr);
    Block mask;
    std::copy_n(stream.data(), 16, mask.data());
    const bool good = tags_equal(xor_block(hash, mask), tag);
    const std::size_t first = batch_bytes - 16;
    std::uint32_t counter = 1 + path->width;
#endif
    if (good) {
        // The payload keystream left in the first batch.
        const auto chunk = std::min(ciphertext.size(), first);
        if (chunk)
            xor_bytes(plaintext.data(), ciphertext.data(), stream.data() + 16, chunk);
        ciphertext = ciphertext.subspan(chunk);
        plaintext = plaintext.subspan(chunk);
        for (; ciphertext.size() >= batch_bytes; counter += path->width) {
            run(counter, plaintext.data(), ciphertext.data());
            ciphertext = ciphertext.subspan(batch_bytes);
            plaintext = plaintext.subspan(batch_bytes);
        }
        if (ciphertext.size() > 16 * std::size_t(path->batch_tail_blocks)) {
            run(counter, stream.data(), nullptr);
            xor_bytes(plaintext.data(), ciphertext.data(), stream.data(), ciphertext.size());
        } else {
            for (; !ciphertext.empty(); counter++) {
                const auto block = engine.block(keys, counter_block(nonce, counter));
                const auto size = std::min(ciphertext.size(), block.size());
                xor_bytes(plaintext.data(), ciphertext.data(), block.data(), size);
                ciphertext = ciphertext.subspan(size);
                plaintext = plaintext.subspan(size);
            }
        }
    }
    secure_zero(&context, sizeof(context));
    secure_zero(stream.data(), batch_bytes);
    return good ? OpenResult::authentic : OpenResult::forged;
}

#ifndef MKV_GCM_FAST_REJECT
// Opens packets too short for the fast open path with E(J0) from the same
// batches as the payload keystream, which is computed into a buffer and
// used only after the tag verifies. Like fast open in the default build,
// this speeds up valid packets and adds keystream work to rejection; the
// fast-reject build keeps the separate E(J0) block.
constexpr std::size_t short_open_bytes = 512;

MKV_INLINE OpenResult short_open(const State& state, const Iv96& nonce, std::span<const Byte> aad,
                                 std::span<const Byte> ciphertext, std::span<Byte> plaintext,
                                 const Gcm::Tag& tag) noexcept {
    const auto size = ciphertext.size();
    if (!state.cipher.engine.plan || size == 0 || size > short_open_bytes)
        return OpenResult::not_applicable;
    static constexpr std::array<Byte, short_open_bytes> zero{};
    alignas(64) std::array<Byte, short_open_bytes> stream;
    Block mask;
    ctr(state.cipher, {nonce, payload_counter}, std::span(stream).first(size), zero.data(), &mask);
    const bool good = tags_equal(xor_block(authenticate(state, aad, ciphertext), mask), tag);
    if (good)
        xor_bytes(plaintext.data(), ciphertext.data(), stream.data(), size);
    secure_zero(stream.data(), size);
    secure_zero(mask.data(), mask.size());
    return good ? OpenResult::authentic : OpenResult::forged;
}
#endif

void encode_length(Byte* out, std::uint64_t bits) noexcept { store_be64(out, bits); }

std::size_t padded_size(std::size_t length) noexcept { return (length + 15) / 16 * 16; }

} // namespace

// Every GHASH call ends with a reduction, so short packets are copied into
// one buffer and hashed in one call, and longer ones hash the last partial
// block of the data with the lengths block.
constexpr std::size_t single_pass_bytes = 160;

Block authenticate(const State& state, std::span<const Byte> aad,
                   std::span<const Byte> data) noexcept {
    const auto* powers = state.powers.data();
    Block value{};
    Block lengths;
    encode_length(lengths.data(), std::uint64_t(aad.size()) * 8);
    encode_length(lengths.data() + 8, std::uint64_t(data.size()) * 8);
    if (aad.size() <= single_pass_bytes && data.size() <= single_pass_bytes - aad.size()) {
        alignas(16) std::array<Byte, single_pass_bytes + 32> buffer;
        const auto data_offset = padded_size(aad.size());
        const auto end = data_offset + padded_size(data.size());
        // Clear the partial blocks before filling them.
        if (data_offset)
            std::memset(buffer.data() + data_offset - 16, 0, 16);
        if (end != data_offset)
            std::memset(buffer.data() + end - 16, 0, 16);
        if (!aad.empty())
            std::memcpy(buffer.data(), aad.data(), aad.size());
        if (!data.empty())
            std::memcpy(buffer.data() + data_offset, data.data(), data.size());
        std::memcpy(buffer.data() + end, lengths.data(), 16);
        state.ghash(value, powers, buffer.data(), end / 16 + 1);
        // The data may be plaintext of a forged packet.
        secure_zero(buffer.data() + data_offset, padded_size(data.size()));
        return value;
    }
    if (aad.size() >= 16)
        state.ghash(value, powers, aad.data(), aad.size() / 16);
    std::array<Block, 2> last{};
    if (const auto tail = aad.size() % 16) {
        std::memcpy(last[0].data(), aad.data() + aad.size() - tail, tail);
        state.ghash(value, powers, last[0].data(), 1);
        last[0] = Block{};
    }
    if (data.size() >= 16)
        state.ghash(value, powers, data.data(), data.size() / 16);
    const auto tail = data.size() % 16;
    if (tail)
        std::memcpy(last[0].data(), data.data() + data.size() - tail, tail);
    last[tail ? 1 : 0] = lengths;
    state.ghash(value, powers, last[0].data(), tail ? 2 : 1);
    return value;
}

void initialize(State& state, const Key256& key, backend::Cipher cipher,
                backend::Ghash ghash) noexcept {
    state = State{};
    state.cipher_backend = cipher;
    state.ghash_backend = ghash;
    setup_cipher(cipher, key, state.cipher);
    setup_ghash(state);
}

void setup_ghash(State& state) noexcept {
    state.powers = {};
    state.powers[0] = state.cipher.engine.block(state.cipher.keys.data(), Block{});
    switch (state.ghash_backend) {
    case backend::Ghash::portable:
        state.ghash = portable_ghash;
        break;
    case backend::Ghash::portable_mul:
        portable_mul_powers(state.powers.data());
        state.ghash = portable_mul_ghash;
        break;
    default:
        state.ghash = arch::setup_ghash(state.ghash_backend, state.powers);
    }
}

std::optional<Gcm::Tag> seal(const State& state, const Iv96& nonce, std::span<const Byte> plaintext,
                             std::span<Byte> ciphertext, std::span<const Byte> aad) noexcept {
    if (!arguments_valid(plaintext, ciphertext, aad))
        return std::nullopt;
    Block mask;
    ctr(state.cipher, {nonce, payload_counter}, ciphertext, plaintext.data(), &mask);
    return xor_block(authenticate(state, aad, ciphertext), mask);
}

Block gmac(const State& state, const Iv96& nonce, std::span<const Byte> data) noexcept {
    return xor_block(authenticate(state, data, {}), tag_mask(state, nonce));
}

bool open(const State& state, const Iv96& nonce, std::span<const Byte> ciphertext,
          const Gcm::Tag& tag, std::span<Byte> plaintext, std::span<const Byte> aad) noexcept {
    if (!arguments_valid(ciphertext, plaintext, aad))
        return false;
    if (const auto result = fast_open(state, nonce, aad, ciphertext, plaintext, tag);
        result != OpenResult::not_applicable)
        return result == OpenResult::authentic;
#ifndef MKV_GCM_FAST_REJECT
    if (const auto result = short_open(state, nonce, aad, ciphertext, plaintext, tag);
        result != OpenResult::not_applicable)
        return result == OpenResult::authentic;
#endif
    if (!tags_equal(xor_block(authenticate(state, aad, ciphertext), tag_mask(state, nonce)), tag))
        return false;
    ctr(state.cipher, {nonce, payload_counter}, plaintext, ciphertext.data(), nullptr);
    return true;
}

} // namespace mkv::detail::gcm
