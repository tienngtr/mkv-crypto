// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include "support.hpp"

#include <mkv/gmac.hpp>

#include <gtest/gtest.h>

#include <array>

namespace mkv::test {
namespace {

struct Inputs {
    Key256 key;
    Nonce nonce;
    std::array<Byte, 600> data;

    Inputs() {
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(5 * i + 3);
        for (unsigned i = 0; i < nonce.size(); ++i)
            nonce[i] = static_cast<Byte>(0x60 + i);
        for (unsigned i = 0; i < data.size(); ++i)
            data[i] = static_cast<Byte>(11 * i + (i >> 5));
    }
};

// Calls f(cipher, ghash, gmac) for every available implementation pair.
template <class F> unsigned for_each_gmac(const Key256& key, F f) {
    unsigned count = 0;
    for (auto cipher : backend::ciphers())
        for (auto ghash : backend::ghashes()) {
            if (!backend::available(cipher) || !backend::available(ghash))
                continue;
            const auto gmac = Gmac::create(key, cipher, ghash);
            if (gmac)
                f(cipher, ghash, *gmac);
            ++count;
        }
    return count;
}

// Sizes cross the single-pass GHASH buffer of 160 bytes and every GHASH
// group of up to eight blocks.
TEST(Gmac, MatchesGcmTagOfEmptyPlaintext) {
    const Inputs in;
    for_each_backend(in.key, [&](Cipher cipher, Ghash ghash, const Gcm& gcm) {
        const Label label(cipher, ghash);
        const auto gmac = Gmac::create(in.key, cipher, ghash);
        ASSERT_TRUE(gmac.has_value()) << label.c_str();
        for (std::size_t size = 0; size <= in.data.size(); size += 7) {
            const auto data = std::span<const Byte>(in.data).first(size);
            const auto expected = gcm.seal(in.nonce, {}, {}, data);
            ASSERT_TRUE(expected.has_value()) << label.c_str() << " size " << size;
            EXPECT_EQ(gmac->compute(in.nonce, data), *expected)
                << label.c_str() << " size " << size << ": GMAC differs from GCM";
        }
    });
}

TEST(Gmac, VerifyAcceptsOnlyTheComputedTag) {
    const Inputs in;
    const auto count = for_each_gmac(in.key, [&](Cipher cipher, Ghash ghash, const Gmac& gmac) {
        const Label label(cipher, ghash);
        for (std::size_t size : {0, 1, 16, 77, 160, 161, 600}) {
            auto data = in.data;
            const auto message = std::span<Byte>(data).first(size);
            const auto tag = gmac.compute(in.nonce, message);
            EXPECT_TRUE(gmac.verify(in.nonce, message, tag)) << label.c_str() << " size " << size;
            for (unsigned bit = 0; bit < 128; bit += 9) {
                auto forged = tag;
                forged[bit / 8] ^= static_cast<Byte>(1u << (bit % 8));
                EXPECT_FALSE(gmac.verify(in.nonce, message, forged))
                    << label.c_str() << " size " << size << ": accepted tag bit " << bit;
            }
            auto nonce = in.nonce;
            nonce[11] ^= 1;
            EXPECT_FALSE(gmac.verify(nonce, message, tag))
                << label.c_str() << " size " << size << ": accepted another nonce";
            if (size) {
                message[size / 2] ^= 0x80;
                EXPECT_FALSE(gmac.verify(in.nonce, message, tag))
                    << label.c_str() << " size " << size << ": accepted altered data";
            }
        }
    });
    EXPECT_GT(count, 0u);
}

TEST(Gmac, CreateSucceedsExactlyForAvailableImplementations) {
    for (unsigned value = 0; value <= unsigned(Cipher::wasm_simd128); ++value) {
        const auto cipher = static_cast<Cipher>(value);
        EXPECT_EQ(backend::available(cipher),
                  Gmac::create(Key256{}, cipher, Ghash::portable).has_value())
            << backend::name(cipher);
    }
    for (unsigned value = 0; value <= unsigned(Ghash::wasm_simd128); ++value) {
        const auto ghash = static_cast<Ghash>(value);
        EXPECT_EQ(backend::available(ghash),
                  Gmac::create(Key256{}, Cipher::portable, ghash).has_value())
            << backend::name(ghash);
    }
}

TEST(Gmac, ReportsChosenImplementations) {
    const Gmac automatic(Key256{});
    const Gcm gcm(Key256{});
    EXPECT_EQ(automatic.cipher(), gcm.cipher()) << "automatic cipher differs from Gcm's";
    EXPECT_EQ(automatic.ghash(), gcm.ghash()) << "automatic GHASH differs from Gcm's";
    for_each_gmac(Key256{}, [](Cipher cipher, Ghash ghash, const Gmac& gmac) {
        EXPECT_EQ(gmac.cipher(), cipher) << Label(cipher, ghash).c_str();
        EXPECT_EQ(gmac.ghash(), ghash) << Label(cipher, ghash).c_str();
    });
}

TEST(Gmac, CopiesComputeTheSameTags) {
    const Inputs in;
    const Gmac original(in.key);
    const auto expected = original.compute(in.nonce, in.data);
    Gmac copy(original);
    EXPECT_EQ(copy.compute(in.nonce, in.data), expected) << "copy constructor";
    Gmac assigned(Key256{});
    assigned = original;
    EXPECT_EQ(assigned.compute(in.nonce, in.data), expected) << "copy assignment";
}

} // namespace
} // namespace mkv::test
