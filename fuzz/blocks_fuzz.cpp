// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Differential fuzzer for raw CTR, ECB and XTS. CTR from a start counter
// chosen by the input must match the portable keystream, which GCM's
// ciphertext fixes, or be rejected exactly when it would pass counter
// 2^32 - 1. ECB of the message's whole blocks must match the portable
// cipher and decrypt back, and portable ECB of GCM's counter blocks must
// give GCM's keystream. XTS of the message, with a second key half derived
// from the key and nonce, must match XTS built from portable ECB, decrypt
// back, and be rejected for messages under a block or equal key halves.
// The message split into units of an input-chosen size must encrypt with
// one encrypt_units call as with one call per unit, from a first unit
// number near 2^64 for odd forged bits, where calls that would pass
// 2^64 - 1 must be rejected. It reads the same inputs as gcm_fuzz.cpp (see
// fuzz_input.hpp); the seed corpus in fuzz/corpus/blocks is replayed as a
// test by replay.cpp.

#include "fuzz_input.hpp"

#include <mkv/backend.hpp>
#include <mkv/raw/ctr.hpp>
#include <mkv/raw/ecb.hpp>
#include <mkv/raw/xts.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

namespace {

using namespace mkv;
using namespace mkv::fuzz;

// The CTR start counter: for odd forged bits, within 32 blocks either side
// of the last start that keeps the message below 2^32, so that half of
// those runs are rejected; otherwise the key's last four bytes.
std::uint32_t ctr_counter(const Input& in) {
    const std::uint64_t blocks = (in.message.size() + 15) / 16;
    if (in.forged_bit & 1)
        return static_cast<std::uint32_t>((std::uint64_t{1} << 32) - blocks + 32 - in.key[0] % 64);
    return static_cast<std::uint32_t>(in.key[28] << 24 | in.key[29] << 16 | in.key[30] << 8 |
                                      in.key[31]);
}

// expected is the portable keystream applied to the message from counter,
// or empty if the run would pass counter 2^32 - 1.
void check_ctr(const raw::Ctr& ctr, const Input& in, std::uint32_t counter,
               std::span<const Byte> expected, bool valid) {
    const auto size = in.message.size();
    std::vector<Byte> out(size, 0x5a);
    require(ctr.apply_keystream(in.nonce, counter, in.message, out) == valid);
    if (!valid) {
        require(untouched(out));
        return;
    }
    require(std::ranges::equal(out, expected));

    // In place, and as two calls split on a block boundary.
    std::vector<Byte> buffer(in.message.begin(), in.message.end());
    require(ctr.apply_keystream_in_place(in.nonce, counter, buffer));
    require(std::ranges::equal(buffer, expected));
    const auto split = std::min(size, 16 * std::size_t(in.forged_bit % 300));
    std::fill(out.begin(), out.end(), 0x5a);
    require(ctr.apply_keystream(in.nonce, counter, in.message.first(split),
                                std::span(out).first(split)));
    require(ctr.apply_keystream(in.nonce, static_cast<std::uint32_t>(counter + split / 16),
                                in.message.subspan(split), std::span(out).subspan(split)));
    require(std::ranges::equal(out, expected));
}

// expected is the portable ECB encryption of the message's whole blocks.
void check_ecb(const raw::Ecb& ecb, const Input& in, std::span<const Byte> expected) {
    const auto whole = in.message.first(expected.size());
    std::vector<Byte> out(whole.size());
    require(ecb.encrypt(whole, out));
    require(std::ranges::equal(out, expected));
    require(ecb.decrypt_in_place(out));
    require(std::ranges::equal(out, whole));
    if (whole.size() != in.message.size()) {
        std::vector<Byte> partial(in.message.size(), 0x5a);
        require(!ecb.encrypt(in.message, partial));
        require(!ecb.decrypt(in.message, partial));
        require(untouched(partial));
    }
}

// x times an XTS tweak, in IEEE 1619's little-endian byte order.
void times_x(Block& tweak) {
    const bool carry = tweak[15] & 0x80;
    for (unsigned i = 15; i > 0; --i)
        tweak[i] = static_cast<Byte>(tweak[i] << 1 | tweak[i - 1] >> 7);
    tweak[0] = static_cast<Byte>(tweak[0] << 1 ^ (carry ? 0x87 : 0));
}

// XTS encryption from its definition, one portable ECB block at a time.
std::vector<Byte> reference_xts(const raw::Xts::Key512& key, const raw::Xts::Tweak& tweak,
                                std::span<const Byte> in) {
    Key256 data_key, tweak_key;
    std::memcpy(data_key.data(), key.data(), 32);
    std::memcpy(tweak_key.data(), key.data() + 32, 32);
    const auto data = raw::Ecb::create(data_key, backend::Cipher::portable);
    const auto tweak_cipher = raw::Ecb::create(tweak_key, backend::Cipher::portable);
    require(data && tweak_cipher);
    Block t;
    require(tweak_cipher->encrypt(tweak, t));
    std::vector<Byte> out(in.size());
    const auto one = [&](const Block& with, const Byte* from, Byte* to) {
        Block x;
        for (unsigned i = 0; i < 16; ++i)
            x[i] = from[i] ^ with[i];
        require(data->encrypt_in_place(x));
        for (unsigned i = 0; i < 16; ++i)
            to[i] = x[i] ^ with[i];
    };
    const auto whole = in.size() / 16, partial = in.size() % 16;
    for (std::size_t j = 0; j + (partial ? 1 : 0) < whole; ++j, times_x(t))
        one(t, &in[16 * j], &out[16 * j]);
    if (partial) {
        const auto last = 16 * (whole - 1);
        Block stolen, padded;
        one(t, &in[last], stolen.data());
        times_x(t);
        std::memcpy(padded.data(), &in[last + 16], partial);
        std::memcpy(padded.data() + partial, stolen.data() + partial, 16 - partial);
        std::memcpy(&out[last + 16], stolen.data(), partial);
        one(t, padded.data(), &out[last]);
    }
    return out;
}

void check_xts(const raw::Xts& xts, const Input& in, const raw::Xts::Tweak& tweak,
               std::span<const Byte> expected) {
    std::vector<Byte> out(in.message.size(), 0x5a);
    if (expected.empty()) {
        require(!xts.encrypt(tweak, in.message, out) && !xts.decrypt(tweak, in.message, out));
        require(untouched(out));
        return;
    }
    require(xts.encrypt(tweak, in.message, out));
    require(std::ranges::equal(out, expected));
    require(xts.decrypt_in_place(tweak, out));
    require(std::ranges::equal(out, in.message));
}

void check_xts_units(const raw::Xts& xts, const Input& in) {
    const std::size_t unit_size =
        16 * (1 + in.nonce[0] % 40) + (in.nonce[1] & 1 ? in.nonce[2] % 16 : 0);
    const auto units = in.message.size() / unit_size;
    const auto data = in.message.first(units * unit_size);
    std::uint64_t first = 0;
    for (unsigned i = 0; i < 8; ++i)
        first |= std::uint64_t{in.key[i]} << (8 * i);
    if (in.forged_bit & 1)
        first = ~std::uint64_t{0} - in.key[8] % 8;
    const bool valid = units == 0 || units - 1 <= ~std::uint64_t{0} - first;
    std::vector<Byte> out(data.size(), 0x5a);
    require(xts.encrypt_units(first, unit_size, data, out) == valid);
    if (!valid) {
        require(untouched(out));
        return;
    }
    std::vector<Byte> expected(data.size());
    for (std::size_t k = 0; k < units; ++k)
        require(xts.encrypt(raw::Xts::data_unit_tweak(first + k),
                            data.subspan(k * unit_size, unit_size),
                            std::span(expected).subspan(k * unit_size, unit_size)));
    require(out == expected);
    require(xts.decrypt_units_in_place(first, unit_size, out));
    require(std::ranges::equal(out, data));
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    initialize();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    Input in;
    if (!parse(data, size, in))
        return 0;
    const auto expected = portable_gcm_ciphertext(in);

    // CTR: GCM's payload is CTR from counter 2, which fixes the portable
    // keystream; every cipher must match it from the chosen counter.
    const auto reference = raw::Ctr::create(in.key, backend::Cipher::portable);
    require(reference.has_value());
    std::vector<Byte> keystream(in.message.size());
    require(reference->apply_keystream(in.nonce, 2, in.message, keystream));
    require(keystream == expected);
    const auto counter = ctr_counter(in);
    const auto blocks = (std::uint64_t{in.message.size()} + 15) / 16;
    const bool valid = blocks <= (std::uint64_t{1} << 32) - counter;
    if (valid)
        require(reference->apply_keystream(in.nonce, counter, in.message, keystream));
    check_ctr(raw::Ctr(in.key), in, counter, keystream, valid);
    for (auto cipher : backend::ciphers())
        if (backend::available(cipher))
            check_ctr(*raw::Ctr::create(in.key, cipher), in, counter, keystream, valid);

    // ECB: the portable encryption of GCM's counter blocks from 2 is GCM's
    // keystream, which ties it to the GCM ciphertext.
    const auto portable_ecb = raw::Ecb::create(in.key, backend::Cipher::portable);
    require(portable_ecb.has_value());
    const auto counter_blocks = std::min<std::size_t>(in.message.size() / 16, 8);
    std::vector<Byte> counters(16 * counter_blocks);
    for (std::size_t b = 0; b < counter_blocks; ++b) {
        std::memcpy(&counters[16 * b], in.nonce.data(), 12);
        counters[16 * b + 15] = static_cast<Byte>(2 + b);
    }
    require(portable_ecb->encrypt_in_place(counters));
    for (std::size_t i = 0; i < counters.size(); ++i)
        require((counters[i] ^ in.message[i]) == expected[i]);
    std::vector<Byte> ecb_expected(in.message.size() / 16 * 16);
    require(portable_ecb->encrypt(in.message.first(ecb_expected.size()), ecb_expected));
    check_ecb(raw::Ecb(in.key), in, ecb_expected);
    for (auto cipher : backend::ciphers())
        if (backend::available(cipher))
            check_ecb(*raw::Ecb::create(in.key, cipher), in, ecb_expected);

    // XTS with the tweak key derived from the key and nonce, which equals
    // the data key for a nonce of twelve 0x5c bytes.
    raw::Xts::Key512 xts_key;
    raw::Xts::Tweak tweak{};
    for (unsigned i = 0; i < 32; ++i) {
        xts_key[i] = in.key[i];
        xts_key[32 + i] = static_cast<Byte>(in.key[i] ^ in.nonce[i % 12] ^ 0x5c);
    }
    std::memcpy(tweak.data(), in.nonce.data(), 12);
    tweak[12] = static_cast<Byte>(in.forged_bit);
    tweak[13] = static_cast<Byte>(in.forged_bit >> 8);
    const bool equal_halves =
        std::all_of(in.nonce.begin(), in.nonce.end(), [](Byte x) { return x == 0x5c; });
    require(raw::Xts::create(xts_key).has_value() != equal_halves);
    if (!equal_halves) {
        const auto xts_expected = in.message.size() >= raw::Xts::min_data_unit
                                      ? reference_xts(xts_key, tweak, in.message)
                                      : std::vector<Byte>();
        check_xts(*raw::Xts::create(xts_key), in, tweak, xts_expected);
        for (auto cipher : backend::ciphers())
            if (backend::available(cipher)) {
                const auto xts = raw::Xts::create(xts_key, cipher);
                check_xts(*xts, in, tweak, xts_expected);
                check_xts_units(*xts, in);
            }
    }
    return 0;
    return 0;
}
