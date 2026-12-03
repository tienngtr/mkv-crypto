// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Tests of CTR: the engine's CTR code with AES engines against NIST
// SP 800-38A, and mkv::raw::Ctr over MKV-128.
#include "aes_engines.hpp"
#include "engine/ctr.hpp"
#include "fixtures.hpp"
#include "support.hpp"

#include <mkv/raw/ctr.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>

namespace mkv::test {
namespace {

using raw::Ctr;

// NIST SP 800-38A F.5.1, F.5.3 and F.5.5: CTR-AES128, -AES192 and -AES256
// encryption. The initial counter block f0..ff is a 96-bit nonce and the
// counter 0xfcfdfeff.
struct AesCtrVector {
    const char* key;
    const char* ciphertext;
};

constexpr AesCtrVector sp800_38a_vectors[] = {
    {"2b7e151628aed2a6abf7158809cf4f3c",
     "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
     "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee"},
    {"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
     "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e94"
     "1e36b26bd1ebc670d1bd1d665620abf74f78a7f6d29809585a97daec58c6b050"},
    {"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
     "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"
     "2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6"},
};

constexpr const char* sp800_38a_plaintext =
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";

TEST(CtrAes, MatchesSp80038aVectors) {
    const auto nonce = hex_array<12>("f0f1f2f3f4f5f6f7f8f9fafb");
    const auto plaintext = hex_array<64>(sp800_38a_plaintext);
    for (const auto& vector : sp800_38a_vectors) {
        std::array<Byte, 32> key_bytes;
        const auto key = hex(vector.key, key_bytes);
        const auto expected = hex_array<64>(vector.ciphertext);
        for (auto layout : layouts) {
            const auto cipher = aes_cipher(key, layout);
            ASSERT_TRUE(cipher.has_value());
            // Every prefix of the message, to end in each block and batch.
            for (std::size_t size = 0; size <= plaintext.size(); ++size) {
                std::array<Byte, 64> out{};
                detail::ctr(*cipher, nonce, 0xfcfdfeff, std::span(out).first(size),
                            plaintext.data(), nullptr);
                EXPECT_TRUE(std::equal(out.begin(), out.begin() + size, expected.begin()))
                    << "AES-" << 8 * key.size() << ", " << name(layout) << ", size " << size;
            }
        }
    }
}

// Starting counters where the 8- and 16-bit carries of the low counter
// bytes fall inside a batch, and where unused lanes of the last batch pass
// 2^32 - 1. Every layout must agree with single blocks.
TEST(CtrAes, BatchedEnginesMatchBlockEngineFromAnyCounter) {
    std::array<Byte, 32> key{};
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(7 * i + 2);
    const detail::Iv96 nonce{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0xff, 0xfe};
    static std::array<Byte, 300> input, expected, output;
    for (unsigned i = 0; i < input.size(); ++i)
        input[i] = static_cast<Byte>(i * 31 + 5);
    const auto reference = aes_cipher(key, Layout::block_only);
    ASSERT_TRUE(reference.has_value());
    constexpr std::uint32_t starts[] = {0, 1, 0xfd, 0xfffd, 0x00fffffe, 0xffffffed, 0xffffffff};
    for (auto start : starts)
        for (std::size_t size = 0; size <= input.size(); size += 5) {
            if ((size + 15) / 16 > std::uint64_t{1} + (0xffffffff - start))
                continue;
            const auto want = std::span(expected).first(size);
            detail::ctr(*reference, nonce, start, want, input.data(), nullptr);
            for (auto layout : layouts) {
                const auto cipher = aes_cipher(key, layout);
                ASSERT_TRUE(cipher.has_value());
                const auto got = std::span(output).first(size);
                detail::ctr(*cipher, nonce, start, got, input.data(), nullptr);
                EXPECT_TRUE(std::ranges::equal(got, want))
                    << name(layout) << ", counter " << start << ", size " << size;
            }
        }
}

struct Inputs {
    Key256 key;
    Ctr::Nonce nonce;
    std::array<Byte, 1100> data;

    Inputs() {
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(3 * i + 1);
        for (unsigned i = 0; i < nonce.size(); ++i)
            nonce[i] = static_cast<Byte>(0x90 + i);
        for (unsigned i = 0; i < data.size(); ++i)
            data[i] = static_cast<Byte>(17 * i + (i >> 6));
    }
};

// Calls f(cipher, ctr) for every available cipher and returns their number.
template <class F> unsigned for_each_cipher(const Key256& key, F f) {
    unsigned count = 0;
    for (auto cipher : backend::ciphers()) {
        if (!backend::available(cipher))
            continue;
        const auto ctr = Ctr::create(key, cipher);
        if (ctr)
            f(cipher, *ctr);
        ++count;
    }
    return count;
}

// GCM encrypts its payload with CTR from counter 2, so the GCM fixtures,
// generated independently of this code, fix the keystream.
TEST(Ctr, MatchesGcmFixtureCiphertext) {
    Key256 key;
    Ctr::Nonce nonce;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i);
    for (unsigned i = 0; i < nonce.size(); ++i)
        nonce[i] = static_cast<Byte>(0x20 + i);
    const auto count = for_each_cipher(key, [&](Cipher cipher, const Ctr& ctr) {
        for (const auto& sample : fixtures) {
            std::array<Byte, 545> data, expected;
            for (unsigned i = 0; i < sample.size; ++i)
                data[i] = static_cast<Byte>(7 + 13 * i);
            const auto message = std::span(data).first(sample.size);
            ASSERT_TRUE(ctr.apply_keystream_in_place(nonce, 2, message))
                << backend::name(cipher) << " size " << sample.size;
            EXPECT_TRUE(std::ranges::equal(message, hex(sample.ciphertext, expected)))
                << backend::name(cipher) << " size " << sample.size;
        }
    });
    EXPECT_GT(count, 0u);
}

// Starting counters where the 8- and 16-bit carries of the low counter
// bytes fall inside SIMD batches of up to 64 blocks, and runs that end at
// 2^32 - 1.
TEST(Ctr, AgreesWithPortableFromAnyCounter) {
    const Inputs in;
    const auto reference = Ctr::create(in.key, Cipher::portable);
    ASSERT_TRUE(reference.has_value());
    constexpr std::uint32_t starts[] = {0, 1, 0xf0, 0xffd0, 0x00ffffe0, 0xffffff00, 0xffffffff};
    for_each_cipher(in.key, [&](Cipher cipher, const Ctr& ctr) {
        for (auto start : starts)
            for (std::size_t size = 0; size <= in.data.size(); size += 23) {
                if ((size + 15) / 16 > std::uint64_t{1} + (0xffffffff - start))
                    continue;
                std::array<Byte, 1100> expected, output;
                const auto want = std::span(expected).first(size);
                const auto got = std::span(output).first(size);
                const auto message = std::span(in.data).first(size);
                ASSERT_TRUE(reference->apply_keystream(in.nonce, start, message, want));
                ASSERT_TRUE(ctr.apply_keystream(in.nonce, start, message, got))
                    << backend::name(cipher) << ", counter " << start << ", size " << size;
                EXPECT_TRUE(std::ranges::equal(got, want))
                    << backend::name(cipher) << ", counter " << start << ", size " << size;
            }
    });
}

TEST(Ctr, ContinuesAcrossCallsOnBlockBoundaries) {
    const Inputs in;
    for_each_cipher(in.key, [&](Cipher cipher, const Ctr& ctr) {
        std::array<Byte, 1100> whole, pieces;
        ASSERT_TRUE(ctr.apply_keystream(in.nonce, 5, in.data, whole));
        std::size_t done = 0;
        for (std::size_t piece : {16, 0, 48, 512, 32, 1100}) {
            const auto size = std::min(piece, in.data.size() - done);
            ASSERT_TRUE(ctr.apply_keystream(in.nonce, static_cast<std::uint32_t>(5 + done / 16),
                                            std::span(in.data).subspan(done, size),
                                            std::span(pieces).subspan(done, size)))
                << backend::name(cipher) << " at " << done;
            done += size;
        }
        EXPECT_TRUE(std::ranges::equal(whole, pieces)) << backend::name(cipher);
    });
}

TEST(Ctr, InPlaceMatchesSeparateBuffersAndRoundTrips) {
    const Inputs in;
    for_each_cipher(in.key, [&](Cipher cipher, const Ctr& ctr) {
        std::array<Byte, 1100> separate, data = in.data;
        ASSERT_TRUE(ctr.apply_keystream(in.nonce, 9, in.data, separate));
        ASSERT_TRUE(ctr.apply_keystream_in_place(in.nonce, 9, data));
        EXPECT_TRUE(std::ranges::equal(data, separate)) << backend::name(cipher);
        EXPECT_FALSE(std::ranges::equal(data, in.data)) << backend::name(cipher);
        ASSERT_TRUE(ctr.apply_keystream_in_place(in.nonce, 9, data));
        EXPECT_TRUE(std::ranges::equal(data, in.data))
            << backend::name(cipher) << ": second pass did not decrypt";
    });
}

bool untouched(std::span<const Byte> bytes) {
    return std::ranges::all_of(bytes, [](Byte x) { return x == 0xa5; });
}

TEST(Ctr, RejectsRunsPastTheLastCounter) {
    const Inputs in;
    const Ctr ctr(in.key);
    std::array<Byte, 1100> out;
    out.fill(0xa5);
    const auto data = std::span(in.data);
    EXPECT_TRUE(ctr.apply_keystream(in.nonce, 0xffffffff, data.first(16), std::span(out).first(16)))
        << "the last counter covers one block";
    out.fill(0xa5);
    EXPECT_FALSE(
        ctr.apply_keystream(in.nonce, 0xffffffff, data.first(17), std::span(out).first(17)))
        << "a second block would wrap the counter";
    EXPECT_TRUE(untouched(out)) << "rejected call wrote output";
    EXPECT_TRUE(
        ctr.apply_keystream(in.nonce, 0xffffffc0, data.first(1024), std::span(out).first(1024)))
        << "64 blocks end at the last counter";
    out.fill(0xa5);
    EXPECT_FALSE(
        ctr.apply_keystream(in.nonce, 0xffffffc1, data.first(1024), std::span(out).first(1024)))
        << "64 blocks from 2^32 - 63 wrap the counter";
    EXPECT_TRUE(untouched(out)) << "rejected call wrote output";
    EXPECT_TRUE(ctr.apply_keystream(in.nonce, 0xffffffff, {}, {})) << "empty data at any counter";
}

TEST(Ctr, RejectsMismatchedOrOverlappingBuffers) {
    const Inputs in;
    const Ctr ctr(in.key);
    std::array<Byte, 1100> out;
    out.fill(0xa5);
    EXPECT_FALSE(
        ctr.apply_keystream(in.nonce, 0, std::span(in.data).first(32), std::span(out).first(31)))
        << "shorter output";
    EXPECT_TRUE(untouched(out)) << "rejected call wrote output";
    EXPECT_FALSE(
        ctr.apply_keystream(in.nonce, 0, std::span(out).first(64), std::span(out).subspan(1, 64)))
        << "partially overlapping buffers";
    EXPECT_TRUE(untouched(out)) << "rejected call wrote output";
}

TEST(Ctr, CreateSucceedsExactlyForAvailableCiphers) {
    for (unsigned value = 0; value <= unsigned(Cipher::wasm_simd128); ++value) {
        const auto cipher = static_cast<Cipher>(value);
        EXPECT_EQ(backend::available(cipher), Ctr::create(Key256{}, cipher).has_value())
            << backend::name(cipher);
    }
    const Ctr automatic(Key256{});
    EXPECT_EQ(automatic.cipher(), Gcm(Key256{}).cipher()) << "automatic cipher differs from Gcm's";
    for_each_cipher(Key256{}, [](Cipher cipher, const Ctr& ctr) {
        EXPECT_EQ(ctr.cipher(), cipher) << backend::name(cipher);
    });
}

TEST(Ctr, CopiesProduceTheSameKeystream) {
    const Inputs in;
    const Ctr original(in.key);
    std::array<Byte, 100> expected, got;
    ASSERT_TRUE(original.apply_keystream(in.nonce, 3, std::span(in.data).first(100), expected));
    const Ctr copy(original);
    ASSERT_TRUE(copy.apply_keystream(in.nonce, 3, std::span(in.data).first(100), got));
    EXPECT_EQ(got, expected) << "copy constructor";
    Ctr assigned(Key256{});
    assigned = original;
    ASSERT_TRUE(assigned.apply_keystream(in.nonce, 3, std::span(in.data).first(100), got));
    EXPECT_EQ(got, expected) << "copy assignment";
}

} // namespace
} // namespace mkv::test
