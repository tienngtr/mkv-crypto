// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include "support.hpp"

#include <mkv/gmac.hpp>
#include <mkv/raw/ctr.hpp>
#include <mkv/raw/ecb.hpp>

#include <gtest/gtest.h>

#include <algorithm>

namespace mkv::test {
namespace {

bool listed(std::span<const Cipher> list, Cipher value) {
    return std::find(list.begin(), list.end(), value) != list.end();
}

bool listed(std::span<const Ghash> list, Ghash value) {
    return std::find(list.begin(), list.end(), value) != list.end();
}

TEST(Backend, ListsStartWithPortable) {
    ASSERT_FALSE(backend::ciphers().empty());
    ASSERT_FALSE(backend::ghashes().empty());
    EXPECT_EQ(backend::ciphers().front(), Cipher::portable);
    EXPECT_EQ(backend::ghashes().front(), Ghash::portable);
}

TEST(Backend, AutomaticResolvesToAvailableImplementations) {
    const Gcm gcm(Key256{});
    EXPECT_NE(gcm.cipher(), Cipher::automatic);
    EXPECT_NE(gcm.ghash(), Ghash::automatic);
    EXPECT_TRUE(backend::available(gcm.cipher()));
    EXPECT_TRUE(backend::available(gcm.ghash()));
}

TEST(Backend, AutomaticPortableGhashUsesMultiplicationsOnlyOnKnownTargets) {
#if defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64) ||         \
    defined(__wasm__)
    constexpr auto portable = Ghash::portable_mul;
#else
    constexpr auto portable = Ghash::portable;
#endif
    const Gcm gcm(Key256{});
    if (gcm.ghash() == Ghash::portable || gcm.ghash() == Ghash::portable_mul)
        EXPECT_EQ(gcm.ghash(), portable)
            << "automatic dispatch picked the wrong portable GHASH for this target";
}

// create takes a key of any size and accepts only 256-bit keys so far, with
// or without explicit implementations; a key read from a larger buffer
// gives the same results as the constructor's.
TEST(Backend, CreateChecksTheKeySize) {
    std::array<Byte, 70> buffer{};
    for (unsigned i = 0; i < buffer.size(); ++i)
        buffer[i] = static_cast<Byte>(5 * i + 1);
    const auto bytes = std::span<const Byte>(buffer);
    for (const std::size_t size : {0, 16, 24, 31, 33, 64}) {
        const auto key = bytes.first(size);
        EXPECT_FALSE(Gcm::create(key).has_value()) << "Gcm, " << size << "-byte key";
        EXPECT_FALSE(Gcm::create(key, Cipher::portable, Ghash::portable).has_value())
            << "Gcm with implementations, " << size << "-byte key";
        EXPECT_FALSE(Gmac::create(key).has_value()) << "Gmac, " << size << "-byte key";
        EXPECT_FALSE(Gmac::create(key, Cipher::portable, Ghash::portable).has_value())
            << "Gmac with implementations, " << size << "-byte key";
        EXPECT_FALSE(raw::Ctr::create(key).has_value()) << "Ctr, " << size << "-byte key";
        EXPECT_FALSE(raw::Ctr::create(key, Cipher::portable).has_value())
            << "Ctr with an implementation, " << size << "-byte key";
        EXPECT_FALSE(raw::Ecb::create(key).has_value()) << "Ecb, " << size << "-byte key";
        EXPECT_FALSE(raw::Ecb::create(key, Cipher::portable).has_value())
            << "Ecb with an implementation, " << size << "-byte key";
    }

    const auto key = bytes.subspan<3, 32>();
    const Nonce nonce{1, 2, 3};
    std::array<Byte, 40> message{}, expected{}, actual{};
    for (unsigned i = 0; i < message.size(); ++i)
        message[i] = static_cast<Byte>(i);

    const auto gcm = Gcm::create(bytes.subspan(3, 32));
    ASSERT_TRUE(gcm.has_value()) << "Gcm from part of a buffer";
    EXPECT_EQ(Gcm(key).seal(nonce, message, expected), gcm->seal(nonce, message, actual))
        << "Gcm tags differ from the constructor's";
    EXPECT_EQ(expected, actual) << "Gcm ciphertext differs from the constructor's";

    const auto gmac = Gmac::create(bytes.subspan(3, 32));
    ASSERT_TRUE(gmac.has_value()) << "Gmac from part of a buffer";
    EXPECT_EQ(Gmac(key).compute(nonce, message), gmac->compute(nonce, message))
        << "Gmac tag differs from the constructor's";

    const auto ctr = raw::Ctr::create(bytes.subspan(3, 32));
    ASSERT_TRUE(ctr.has_value()) << "Ctr from part of a buffer";
    EXPECT_TRUE(raw::Ctr(key).apply_keystream(nonce, 2, message, expected));
    EXPECT_TRUE(ctr->apply_keystream(nonce, 2, message, actual));
    EXPECT_EQ(expected, actual) << "Ctr keystream differs from the constructor's";

    const auto ecb = raw::Ecb::create(bytes.subspan(3, 32), Cipher::portable);
    ASSERT_TRUE(ecb.has_value()) << "Ecb from part of a buffer";
    const auto blocks = std::span<const Byte>(message).first(32);
    EXPECT_TRUE(raw::Ecb(key).encrypt(blocks, std::span(expected).first(32)));
    EXPECT_TRUE(ecb->encrypt(blocks, std::span(actual).first(32)));
    EXPECT_EQ(expected, actual) << "Ecb ciphertext differs from the constructor's";
}

TEST(Backend, CreateSucceedsExactlyForAvailableCiphers) {
    for (unsigned value = 0; value <= unsigned(Cipher::wasm_simd128); ++value) {
        const auto cipher = static_cast<Cipher>(value);
        EXPECT_NE(backend::name(cipher), "unknown") << value;
        EXPECT_TRUE(cipher == Cipher::automatic || listed(backend::ciphers(), cipher) ||
                    !backend::available(cipher))
            << backend::name(cipher);
        EXPECT_EQ(backend::available(cipher),
                  Gcm::create(Key256{}, cipher, Ghash::portable).has_value())
            << backend::name(cipher);
    }
}

TEST(Backend, CreateSucceedsExactlyForAvailableGhashes) {
    for (unsigned value = 0; value <= unsigned(Ghash::wasm_simd128); ++value) {
        const auto ghash = static_cast<Ghash>(value);
        EXPECT_NE(backend::name(ghash), "unknown") << value;
        EXPECT_TRUE(ghash == Ghash::automatic || listed(backend::ghashes(), ghash) ||
                    !backend::available(ghash))
            << backend::name(ghash);
        EXPECT_EQ(backend::available(ghash),
                  Gcm::create(Key256{}, Cipher::portable, ghash).has_value())
            << backend::name(ghash);
    }
}

TEST(Backend, CreatedObjectReportsRequestedImplementations) {
    for_each_backend(Key256{}, [](Cipher cipher, Ghash ghash, const Gcm& gcm) {
        EXPECT_EQ(gcm.cipher(), cipher) << Label(cipher, ghash).c_str();
        EXPECT_EQ(gcm.ghash(), ghash) << Label(cipher, ghash).c_str();
    });
}

} // namespace
} // namespace mkv::test
