// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Tests of ECB: the engine's block batches and inverse cipher with AES
// engines against NIST SP 800-38A, and mkv::raw::Ecb over MKV-128.
#include "aes_engines.hpp"
#include "engine/engine.hpp"
#include "mkv128/mkv128.hpp"
#include "support.hpp"
#include "tcvn_vectors.hpp"

#include <mkv/raw/ecb.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>

namespace mkv::test {
namespace {

using raw::Ecb;

// NIST SP 800-38A F.1.1, F.1.3 and F.1.5: ECB-AES128, -AES192 and -AES256.
struct AesEcbVector {
    const char* key;
    const char* ciphertext;
};

constexpr AesEcbVector sp800_38a_vectors[] = {
    {"2b7e151628aed2a6abf7158809cf4f3c",
     "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
     "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4"},
    {"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
     "bd334f1d6e45f25ff712a214571fa5cc974104846d0ad3ad7734ecb3ecee4eef"
     "ef7afd2270e2e60adce0ba2face6444e9a4b41ba738d6c72fb16691603c18e0e"},
    {"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
     "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870"
     "b6ed21b99ca6f4f9f153e7b1beafed1d23304b7a39f9f3ff067d8d8f9e24ecc7"},
};

constexpr const char* sp800_38a_plaintext =
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";

TEST(EcbAes, MatchesSp80038aVectors) {
    const auto plaintext = hex_array<64>(sp800_38a_plaintext);
    for (const auto& vector : sp800_38a_vectors) {
        std::array<Byte, 32> key_bytes;
        const auto key = hex(vector.key, key_bytes);
        const auto expected = hex_array<64>(vector.ciphertext);
        const auto cipher = aes_block_cipher(key);
        ASSERT_TRUE(cipher.has_value());
        for (std::size_t blocks = 0; blocks <= 4; ++blocks) {
            std::array<Byte, 64> encrypted{}, decrypted{};
            detail::encrypt_blocks(*cipher, plaintext.data(), encrypted.data(), blocks);
            EXPECT_TRUE(
                std::equal(encrypted.begin(), encrypted.begin() + 16 * blocks, expected.begin()))
                << "AES-" << 8 * key.size() << " encryption, " << blocks << " blocks";
            detail::decrypt_blocks(*cipher, expected.data(), decrypted.data(), blocks);
            EXPECT_TRUE(
                std::equal(decrypted.begin(), decrypted.begin() + 16 * blocks, plaintext.begin()))
                << "AES-" << 8 * key.size() << " decryption, " << blocks << " blocks";
        }
    }
}

struct Inputs {
    Key256 key;
    std::array<Byte, 16 * 70> data;

    Inputs() {
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(9 * i + 4);
        for (unsigned i = 0; i < data.size(); ++i)
            data[i] = static_cast<Byte>(13 * i + (i >> 7));
    }
};

// Calls f(cipher, ecb) for every available cipher and returns their number.
template <class F> unsigned for_each_cipher(const Key256& key, F f) {
    unsigned count = 0;
    for (auto cipher : backend::ciphers()) {
        if (!backend::available(cipher))
            continue;
        const auto ecb = Ecb::create(key, cipher);
        if (ecb)
            f(cipher, *ecb);
        ++count;
    }
    return count;
}

TEST(Ecb, MatchesTcvnA13) {
    const auto key = hex_array<32>(tcvn::a13_key);
    const auto plaintext = hex_array<16>(tcvn::a13_plaintext);
    const auto ciphertext = hex_array<16>(tcvn::a13_ciphertext);
    const auto count = for_each_cipher(key, [&](Cipher cipher, const Ecb& ecb) {
        Block out;
        ASSERT_TRUE(ecb.encrypt(plaintext, out));
        EXPECT_EQ(out, ciphertext) << backend::name(cipher) << " encryption";
        ASSERT_TRUE(ecb.decrypt(ciphertext, out));
        EXPECT_EQ(out, plaintext) << backend::name(cipher) << " decryption";
    });
    EXPECT_GT(count, 0u);
}

// Every count of blocks up to 70 crosses the portable batches of two and
// four and the SIMD batch widths, against the portable block function.
TEST(Ecb, MatchesSingleBlocksForEveryCount) {
    const Inputs in;
    detail::Schedule keys;
    detail::expand(in.key, keys, detail::portable_double_round);
    detail::portable_prepare(keys);
    std::array<Byte, sizeof(in.data)> expected;
    for (std::size_t i = 0; i < in.data.size(); i += 16) {
        Block block;
        std::copy_n(in.data.begin() + i, 16, block.begin());
        block = detail::portable_block(keys.data(), block);
        std::copy_n(block.begin(), 16, expected.begin() + i);
    }
    for_each_cipher(in.key, [&](Cipher cipher, const Ecb& ecb) {
        for (std::size_t blocks = 0; blocks <= 70; ++blocks) {
            std::array<Byte, sizeof(in.data)> encrypted, decrypted;
            const auto size = 16 * blocks;
            ASSERT_TRUE(
                ecb.encrypt(std::span(in.data).first(size), std::span(encrypted).first(size)));
            EXPECT_TRUE(std::equal(encrypted.begin(), encrypted.begin() + size, expected.begin()))
                << backend::name(cipher) << " encryption, " << blocks << " blocks";
            ASSERT_TRUE(
                ecb.decrypt(std::span(expected).first(size), std::span(decrypted).first(size)));
            EXPECT_TRUE(std::equal(decrypted.begin(), decrypted.begin() + size, in.data.begin()))
                << backend::name(cipher) << " decryption, " << blocks << " blocks";
        }
    });
}

TEST(Ecb, InPlaceMatchesSeparateBuffers) {
    const Inputs in;
    for_each_cipher(in.key, [&](Cipher cipher, const Ecb& ecb) {
        std::array<Byte, sizeof(in.data)> separate, data = in.data;
        ASSERT_TRUE(ecb.encrypt(in.data, separate));
        ASSERT_TRUE(ecb.encrypt_in_place(data));
        EXPECT_EQ(data, separate) << backend::name(cipher) << " encryption";
        ASSERT_TRUE(ecb.decrypt_in_place(data));
        EXPECT_EQ(data, in.data) << backend::name(cipher) << " decryption";
    });
}

bool untouched(std::span<const Byte> bytes) {
    return std::ranges::all_of(bytes, [](Byte x) { return x == 0xa5; });
}

TEST(Ecb, RejectsPartialBlocksAndBadBuffers) {
    const Inputs in;
    const Ecb ecb(in.key);
    std::array<Byte, 96> out;
    const auto data = std::span(in.data);
    for (bool decrypt : {false, true}) {
        const auto run = [&](std::span<const Byte> from, std::span<Byte> to) {
            return decrypt ? ecb.decrypt(from, to) : ecb.encrypt(from, to);
        };
        const char* what = decrypt ? "decryption" : "encryption";
        out.fill(0xa5);
        EXPECT_FALSE(run(data.first(17), std::span(out).first(17))) << what << ": partial block";
        EXPECT_FALSE(run(data.first(15), std::span(out).first(15))) << what << ": short block";
        EXPECT_FALSE(run(data.first(32), std::span(out).first(48))) << what << ": longer output";
        EXPECT_TRUE(untouched(out)) << what << ": rejected call wrote output";
        EXPECT_FALSE(run(std::span(out).first(64), std::span(out).subspan(16, 64)))
            << what << ": partially overlapping buffers";
        EXPECT_TRUE(untouched(out)) << what << ": rejected call wrote output";
        EXPECT_TRUE(run({}, {})) << what << ": empty data";
    }
}

TEST(Ecb, CreateSucceedsExactlyForAvailableCiphers) {
    for (unsigned value = 0; value <= unsigned(Cipher::wasm_simd128); ++value) {
        const auto cipher = static_cast<Cipher>(value);
        EXPECT_EQ(backend::available(cipher), Ecb::create(Key256{}, cipher).has_value())
            << backend::name(cipher);
    }
    const Ecb automatic(Key256{});
    EXPECT_EQ(automatic.cipher(), Gcm(Key256{}).cipher()) << "automatic cipher differs from Gcm's";
    for_each_cipher(Key256{}, [](Cipher cipher, const Ecb& ecb) {
        EXPECT_EQ(ecb.cipher(), cipher) << backend::name(cipher);
    });
}

TEST(Ecb, CopiesEncryptAndDecryptTheSame) {
    const Inputs in;
    const Ecb original(in.key);
    std::array<Byte, 64> expected, got;
    const auto data = std::span(in.data).first(64);
    ASSERT_TRUE(original.encrypt(data, expected));
    const Ecb copy(original);
    ASSERT_TRUE(copy.encrypt(data, got));
    EXPECT_EQ(got, expected) << "copy constructor, encryption";
    Ecb assigned(Key256{});
    assigned = original;
    ASSERT_TRUE(assigned.encrypt(data, got));
    EXPECT_EQ(got, expected) << "copy assignment, encryption";
    ASSERT_TRUE(assigned.decrypt_in_place(got));
    EXPECT_TRUE(std::ranges::equal(got, data)) << "copy assignment, decryption";
}

} // namespace
} // namespace mkv::test
