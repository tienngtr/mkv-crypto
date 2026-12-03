// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Tests of XTS: the mode code with AES engines against IEEE 1619, and
// mkv::raw::Xts over MKV-128 against XTS built from ECB of each key half.
#include "aes_engines.hpp"
#include "raw/xts.hpp"
#include "support.hpp"

#include <mkv/raw/ecb.hpp>
#include <mkv/raw/xts.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>

namespace mkv::test {
namespace {

using raw::Ecb;
using raw::Xts;

// IEEE 1619-2018 Annex B: vectors 1 to 4 and 15 to 18 for XTS-AES-128,
// vector 10 for XTS-AES-256. The tweak is the data unit number in
// little-endian order; 4 and 10 encrypt 512 bytes of 00..ff twice, whose
// ciphertexts come from OpenSSL and start as in the standard. 15 to 18
// encrypt 17 to 20 bytes with ciphertext stealing.
struct AesXtsVector {
    const char* data_key;
    const char* tweak_key;
    const char* tweak;
    const char* plaintext;
    const char* ciphertext;
};

constexpr const char* twice_00_to_ff =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

constexpr const char* zero_tweak = "00000000000000000000000000000000";
constexpr const char* tweak_3333333333 = "33333333330000000000000000000000";
constexpr const char* tweak_123456789a = "9a785634120000000000000000000000";
constexpr const char* key_ff_to_f0 = "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0";
constexpr const char* key_bf_to_b0 = "bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0";
constexpr const char* bytes_44 = "4444444444444444444444444444444444444444444444444444444444444444";

constexpr AesXtsVector ieee1619_vectors[] = {
    {"00000000000000000000000000000000", "00000000000000000000000000000000", zero_tweak,
     "0000000000000000000000000000000000000000000000000000000000000000",
     "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e"},
    {"11111111111111111111111111111111", "22222222222222222222222222222222", tweak_3333333333,
     bytes_44, "c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0"},
    {key_ff_to_f0, "22222222222222222222222222222222", tweak_3333333333, bytes_44,
     "af85336b597afc1a900b2eb21ec949d292df4c047e0b21532186a5971a227a89"},
    {"27182818284590452353602874713526", "31415926535897932384626433832795", zero_tweak,
     twice_00_to_ff,
     "27a7479befa1d476489f308cd4cfa6e2a96e4bbe3208ff25287dd3819616e89c"
     "c78cf7f5e543445f8333d8fa7f56000005279fa5d8b5e4ad40e736ddb4d35412"
     "328063fd2aab53e5ea1e0a9f332500a5df9487d07a5c92cc512c8866c7e860ce"
     "93fdf166a24912b422976146ae20ce846bb7dc9ba94a767aaef20c0d61ad0265"
     "5ea92dc4c4e41a8952c651d33174be51a10c421110e6d81588ede82103a252d8"
     "a750e8768defffed9122810aaeb99f9172af82b604dc4b8e51bcb08235a6f434"
     "1332e4ca60482a4ba1a03b3e65008fc5da76b70bf1690db4eae29c5f1badd03c"
     "5ccf2a55d705ddcd86d449511ceb7ec30bf12b1fa35b913f9f747a8afd1b130e"
     "94bff94effd01a91735ca1726acd0b197c4e5b03393697e126826fb6bbde8ecc"
     "1e08298516e2c9ed03ff3c1b7860f6de76d4cecd94c8119855ef5297ca67e9f3"
     "e7ff72b1e99785ca0a7e7720c5b36dc6d72cac9574c8cbbc2f801e23e56fd344"
     "b07f22154beba0f08ce8891e643ed995c94d9a69c9f1b5f499027a78572aeebd"
     "74d20cc39881c213ee770b1010e4bea718846977ae119f7a023ab58cca0ad752"
     "afe656bb3c17256a9f6e9bf19fdd5a38fc82bbe872c5539edb609ef4f79c203e"
     "bb140f2e583cb2ad15b4aa5b655016a8449277dbd477ef2c8d6c017db738b18d"
     "eb4a427d1923ce3ff262735779a418f20a282df920147beabe421ee5319d0568"},
    {"2718281828459045235360287471352662497757247093699959574966967627",
     "3141592653589793238462643383279502884197169399375105820974944592",
     "ff000000000000000000000000000000", twice_00_to_ff,
     "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b"
     "5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd"
     "5776926c49a3095eb108fd1098baec70aaa66999a72a82f27d848b21d4a741b0"
     "c5cd4d5fff9dac89aeba122961d03a757123e9870f8acf1000020887891429ca"
     "2a3e7a7d7df7b10355165c8b9a6d0a7de8b062c4500dc4cd120c0f7418dae3d0"
     "b5781c34803fa75421c790dfe1de1834f280d7667b327f6c8cd7557e12ac3a0f"
     "93ec05c52e0493ef31a12d3d9260f79a289d6a379bc70c50841473d1a8cc81ec"
     "583e9645e07b8d9670655ba5bbcfecc6dc3966380ad8fecb17b6ba02469a020a"
     "84e18e8f84252070c13e9f1f289be54fbc481457778f616015e1327a02b140f1"
     "505eb309326d68378f8374595c849d84f4c333ec4423885143cb47bd71c5edae"
     "9be69a2ffeceb1bec9de244fbe15992b11b77c040f12bd8f6a975a44a0f90c29"
     "a9abc3d4d893927284c58754cce294529f8614dcd2aba991925fedc4ae74ffac"
     "6e333b93eb4aff0479da9a410e4450e0dd7ae4c6e2910900575da401fc07059f"
     "645e8b7e9bfdef33943054ff84011493c27b3429eaedb4ed5376441a77ed4385"
     "1ad77f16f541dfd269d50d6a5f14fb0aab1cbb4c1550be97f7ab4066193c4caa"
     "773dad38014bd2092fa755c824bb5e54c4f36ffda9fcea70b9c6e693e148c151"},
    {key_ff_to_f0, key_bf_to_b0, tweak_123456789a, "000102030405060708090a0b0c0d0e0f10",
     "6c1625db4671522d3d7599601de7ca09ed"},
    {key_ff_to_f0, key_bf_to_b0, tweak_123456789a, "000102030405060708090a0b0c0d0e0f1011",
     "d069444b7a7e0cab09e24447d24deb1fedbf"},
    {key_ff_to_f0, key_bf_to_b0, tweak_123456789a, "000102030405060708090a0b0c0d0e0f101112",
     "e5df1351c0544ba1350b3363cd8ef4beedbf9d"},
    {key_ff_to_f0, key_bf_to_b0, tweak_123456789a, "000102030405060708090a0b0c0d0e0f10111213",
     "9d84c813f719aa2c7be3f66171c7c5c2edbf9dac"},
};

TEST(XtsAes, MatchesIeee1619Vectors) {
    unsigned number = 0;
    for (const auto& vector : ieee1619_vectors) {
        ++number;
        std::array<Byte, 32> data_key_bytes, tweak_key_bytes;
        const auto data = aes_block_cipher(hex(vector.data_key, data_key_bytes));
        const auto tweak_cipher =
            aes_cipher(hex(vector.tweak_key, tweak_key_bytes), Layout::block_only);
        ASSERT_TRUE(data.has_value() && tweak_cipher.has_value());
        const auto tweak = hex_array<16>(vector.tweak);
        std::array<Byte, 512> plaintext_bytes, ciphertext_bytes, out, back;
        const auto plaintext = hex(vector.plaintext, plaintext_bytes);
        const auto expected = hex(vector.ciphertext, ciphertext_bytes);
        const auto size = plaintext.size();
        detail::xts_encrypt(*data, *tweak_cipher, tweak, plaintext, std::span(out).first(size));
        EXPECT_TRUE(std::ranges::equal(std::span(out).first(size), expected))
            << "vector " << number << " encryption";
        detail::xts_decrypt(*data, *tweak_cipher, tweak, expected, std::span(back).first(size));
        EXPECT_TRUE(std::ranges::equal(std::span(back).first(size), plaintext))
            << "vector " << number << " decryption";
        // In place.
        std::copy(plaintext.begin(), plaintext.end(), out.begin());
        detail::xts_encrypt(*data, *tweak_cipher, tweak, std::span(out).first(size),
                            std::span(out).first(size));
        EXPECT_TRUE(std::ranges::equal(std::span(out).first(size), expected))
            << "vector " << number << " encryption in place";
        detail::xts_decrypt(*data, *tweak_cipher, tweak, std::span(out).first(size),
                            std::span(out).first(size));
        EXPECT_TRUE(std::ranges::equal(std::span(out).first(size), plaintext))
            << "vector " << number << " decryption in place";
    }
}

TEST(XtsAes, AcceptsDataUnitsFromOneBlockTo2To20Blocks) {
    EXPECT_FALSE(detail::xts_size_valid(0));
    EXPECT_FALSE(detail::xts_size_valid(15));
    EXPECT_TRUE(detail::xts_size_valid(16));
    EXPECT_TRUE(detail::xts_size_valid(17));
    EXPECT_TRUE(detail::xts_size_valid(std::size_t{16} << 20));
    EXPECT_FALSE(detail::xts_size_valid((std::size_t{16} << 20) + 1));
    EXPECT_EQ(Xts::min_data_unit, 16u);
    EXPECT_EQ(Xts::max_data_unit, detail::xts_max_bytes);
}

Xts::Key512 test_key() {
    Xts::Key512 key;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(7 * i + 1);
    return key;
}

// x times a tweak in IEEE 1619's little-endian byte order.
void times_x(Block& tweak) {
    const bool carry = tweak[15] & 0x80;
    for (unsigned i = 15; i > 0; --i)
        tweak[i] = static_cast<Byte>(tweak[i] << 1 | tweak[i - 1] >> 7);
    tweak[0] = static_cast<Byte>(tweak[0] << 1 ^ (carry ? 0x87 : 0));
}

// XTS from its definition, one ECB block at a time with each key half.
void reference_xts(const Xts::Key512& key, const Xts::Tweak& tweak, bool encrypt,
                   std::span<const Byte> in, std::span<Byte> out) {
    Key256 data_key, tweak_key;
    std::copy_n(key.begin(), 32, data_key.begin());
    std::copy_n(key.begin() + 32, 32, tweak_key.begin());
    const Ecb data(data_key), tweak_cipher(tweak_key);
    Block t;
    ASSERT_TRUE(tweak_cipher.encrypt(tweak, t));
    const auto one = [&](const Block& with, const Byte* from, Byte* to) {
        Block x;
        for (unsigned i = 0; i < 16; ++i)
            x[i] = from[i] ^ with[i];
        ASSERT_TRUE(encrypt ? data.encrypt_in_place(x) : data.decrypt_in_place(x));
        for (unsigned i = 0; i < 16; ++i)
            to[i] = x[i] ^ with[i];
    };
    const auto whole = in.size() / 16, partial = in.size() % 16;
    const auto plain = partial ? whole - 1 : whole;
    for (std::size_t j = 0; j < plain; ++j, times_x(t))
        one(t, &in[16 * j], &out[16 * j]);
    if (!partial)
        return;
    auto next = t;
    times_x(next);
    const auto last = 16 * (whole - 1);
    Block first_pass, second_input;
    one(encrypt ? t : next, &in[last], first_pass.data());
    std::copy_n(&in[last + 16], partial, second_input.begin());
    std::copy(first_pass.begin() + partial, first_pass.end(), second_input.begin() + partial);
    std::copy_n(first_pass.begin(), partial, &out[last + 16]);
    one(encrypt ? next : t, second_input.data(), &out[last]);
}

// Calls f(cipher, xts) for every available cipher and returns their number.
template <class F> unsigned for_each_cipher(const Xts::Key512& key, F f) {
    unsigned count = 0;
    for (auto cipher : backend::ciphers()) {
        if (!backend::available(cipher))
            continue;
        const auto xts = Xts::create(key, cipher);
        if (xts)
            f(cipher, *xts);
        ++count;
    }
    return count;
}

// Sizes from one block to 70 blocks, with and without a partial block,
// across the portable batches and the SIMD batch widths.
constexpr std::size_t max_size = 16 * 70 + 15;

struct Data {
    std::array<Byte, max_size> bytes;

    Data() {
        for (unsigned i = 0; i < bytes.size(); ++i)
            bytes[i] = static_cast<Byte>(29 * i + (i >> 8));
    }
};

TEST(Xts, MatchesXtsBuiltFromEcb) {
    const auto key = test_key();
    const Data data;
    const auto tweak = Xts::data_unit_tweak(0x0123456789abcdef);
    const auto count = for_each_cipher(key, [&](Cipher cipher, const Xts& xts) {
        for (std::size_t size = 16; size <= max_size; size += size < 80 ? 1 : 37) {
            std::array<Byte, max_size> expected, got, back;
            const auto in = std::span(data.bytes).first(size);
            reference_xts(key, tweak, true, in, std::span(expected).first(size));
            ASSERT_TRUE(xts.encrypt(tweak, in, std::span(got).first(size)))
                << backend::name(cipher) << " size " << size;
            EXPECT_TRUE(std::equal(got.begin(), got.begin() + size, expected.begin()))
                << backend::name(cipher) << " encryption, size " << size;
            reference_xts(key, tweak, false, std::span(expected).first(size),
                          std::span(back).first(size));
            EXPECT_TRUE(std::equal(back.begin(), back.begin() + size, in.begin()))
                << "reference decryption, size " << size;
            ASSERT_TRUE(
                xts.decrypt(tweak, std::span(expected).first(size), std::span(back).first(size)));
            EXPECT_TRUE(std::equal(back.begin(), back.begin() + size, in.begin()))
                << backend::name(cipher) << " decryption, size " << size;
        }
    });
    EXPECT_GT(count, 0u);
}

TEST(Xts, InPlaceMatchesSeparateBuffers) {
    const auto key = test_key();
    const Data data;
    const auto tweak = Xts::data_unit_tweak(77);
    for_each_cipher(key, [&](Cipher cipher, const Xts& xts) {
        for (std::size_t size : {16, 17, 31, 32, 100, 512, 1000}) {
            std::array<Byte, max_size> separate, buffer;
            const auto in = std::span(data.bytes).first(size);
            const auto inside = std::span(buffer).first(size);
            ASSERT_TRUE(xts.encrypt(tweak, in, std::span(separate).first(size)));
            std::copy(in.begin(), in.end(), buffer.begin());
            ASSERT_TRUE(xts.encrypt_in_place(tweak, inside));
            EXPECT_TRUE(std::equal(inside.begin(), inside.end(), separate.begin()))
                << backend::name(cipher) << " encryption, size " << size;
            ASSERT_TRUE(xts.decrypt_in_place(tweak, inside));
            EXPECT_TRUE(std::ranges::equal(inside, in))
                << backend::name(cipher) << " decryption, size " << size;
        }
    });
}

bool untouched(std::span<const Byte> bytes) {
    return std::ranges::all_of(bytes, [](Byte x) { return x == 0xa5; });
}

// Unit sizes from one block to 4,096 bytes, with partial blocks, and runs
// that cross the 64 units encrypted per call, against one call per unit.
TEST(Xts, UnitsMatchOneCallPerUnit) {
    const auto key = test_key();
    static std::array<Byte, 36864> data, expected, got, back;
    for (unsigned i = 0; i < data.size(); ++i)
        data[i] = static_cast<Byte>(31 * i + (i >> 9));

    struct Case {
        std::size_t unit_size, units;
    };

    constexpr Case cases[] = {{16, 70},  {17, 70},  {48, 65},  {512, 3}, {512, 64},
                              {512, 70}, {1000, 9}, {4096, 1}, {4096, 9}};
    const auto count = for_each_cipher(key, [&](Cipher cipher, const Xts& xts) {
        for (const auto& c : cases)
            for (std::uint64_t first : {std::uint64_t{0}, ~std::uint64_t{0} - (c.units - 1)}) {
                const auto size = c.unit_size * c.units;
                const auto in = std::span(data).first(size);
                for (std::size_t k = 0; k < c.units; ++k)
                    ASSERT_TRUE(xts.encrypt(
                        Xts::data_unit_tweak(first + k), in.subspan(k * c.unit_size, c.unit_size),
                        std::span(expected).subspan(k * c.unit_size, c.unit_size)));
                const auto label = [&] {
                    return std::string(backend::name(cipher)) + ", " + std::to_string(c.units) +
                           " units of " + std::to_string(c.unit_size) + " from " +
                           std::to_string(first);
                };
                ASSERT_TRUE(xts.encrypt_units(first, c.unit_size, in, std::span(got).first(size)))
                    << label();
                EXPECT_TRUE(std::equal(got.begin(), got.begin() + size, expected.begin()))
                    << label() << ": encryption";
                ASSERT_TRUE(xts.decrypt_units(first, c.unit_size, std::span(expected).first(size),
                                              std::span(back).first(size)));
                EXPECT_TRUE(std::equal(back.begin(), back.begin() + size, in.begin()))
                    << label() << ": decryption";
                std::copy(in.begin(), in.end(), back.begin());
                ASSERT_TRUE(
                    xts.encrypt_units_in_place(first, c.unit_size, std::span(back).first(size)));
                EXPECT_TRUE(std::equal(back.begin(), back.begin() + size, expected.begin()))
                    << label() << ": encryption in place";
                ASSERT_TRUE(
                    xts.decrypt_units_in_place(first, c.unit_size, std::span(back).first(size)));
                EXPECT_TRUE(std::equal(back.begin(), back.begin() + size, in.begin()))
                    << label() << ": decryption in place";
            }
    });
    EXPECT_GT(count, 0u);
}

TEST(Xts, UnitsRejectBadArguments) {
    const auto xts = Xts::create(test_key());
    ASSERT_TRUE(xts.has_value());
    const Data data;
    const auto in = std::span(data.bytes);
    std::array<Byte, 1024> out;
    out.fill(0xa5);
    const auto last = ~std::uint64_t{0};
    EXPECT_FALSE(xts->encrypt_units(0, 512, in.first(1000), std::span(out).first(1000)))
        << "partial unit";
    EXPECT_FALSE(xts->encrypt_units(0, 15, in.first(30), std::span(out).first(30)))
        << "units under a block";
    EXPECT_FALSE(xts->encrypt_units(0, 0, {}, {})) << "unit size 0";
    EXPECT_FALSE(xts->encrypt_units(0, Xts::max_data_unit + 16, {}, {})) << "units too long";
    EXPECT_FALSE(xts->encrypt_units(0, 512, in.first(512), std::span(out).first(1024)))
        << "longer output";
    EXPECT_FALSE(xts->decrypt_units(last, 512, in.first(1024), std::span(out).first(1024)))
        << "unit numbers past 2^64 - 1";
    EXPECT_TRUE(untouched(out)) << "rejected call wrote output";
    EXPECT_FALSE(
        xts->encrypt_units(0, 32, std::span(out).first(64), std::span(out).subspan(16, 64)))
        << "partially overlapping buffers";
    EXPECT_TRUE(untouched(out)) << "rejected call wrote output";
    EXPECT_TRUE(xts->encrypt_units(last, 512, in.first(512), std::span(out).first(512)))
        << "the last unit number";
    EXPECT_TRUE(xts->encrypt_units(last, 512, {}, {})) << "no units";
}

TEST(Xts, TweakAndKeyHalvesChangeTheCiphertext) {
    const auto key = test_key();
    const Data data;
    const auto in = std::span(data.bytes).first(40);
    const auto xts = Xts::create(key);
    ASSERT_TRUE(xts.has_value());
    std::array<Byte, 40> base, other;
    ASSERT_TRUE(xts->encrypt(Xts::data_unit_tweak(5), in, base));
    ASSERT_TRUE(xts->encrypt(Xts::data_unit_tweak(6), in, other));
    EXPECT_NE(base, other) << "another tweak";
    for (unsigned byte : {0u, 63u}) {
        auto changed = key;
        changed[byte] ^= 1;
        const auto altered = Xts::create(changed);
        ASSERT_TRUE(altered.has_value());
        ASSERT_TRUE(altered->encrypt(Xts::data_unit_tweak(5), in, other));
        EXPECT_NE(base, other) << "key byte " << byte;
    }
}

TEST(Xts, DataUnitTweakIsLittleEndian) {
    const auto tweak = Xts::data_unit_tweak(0x123456789a);
    EXPECT_EQ(tweak, hex_array<16>(tweak_123456789a));
    EXPECT_EQ(Xts::data_unit_tweak(0xffffffffffffffff),
              hex_array<16>("ffffffffffffffff0000000000000000"));
}

TEST(Xts, RejectsShortDataUnitsAndBadBuffers) {
    const auto xts = Xts::create(test_key());
    ASSERT_TRUE(xts.has_value());
    const Data data;
    const auto in = std::span(data.bytes);
    const auto tweak = Xts::data_unit_tweak(1);
    std::array<Byte, 96> out;
    for (bool decrypt : {false, true}) {
        const auto run = [&](std::span<const Byte> from, std::span<Byte> to) {
            return decrypt ? xts->decrypt(tweak, from, to) : xts->encrypt(tweak, from, to);
        };
        const char* what = decrypt ? "decryption" : "encryption";
        out.fill(0xa5);
        EXPECT_FALSE(run({}, {})) << what << ": empty data unit";
        EXPECT_FALSE(run(in.first(15), std::span(out).first(15))) << what << ": under a block";
        EXPECT_FALSE(run(in.first(32), std::span(out).first(33))) << what << ": longer output";
        EXPECT_TRUE(untouched(out)) << what << ": rejected call wrote output";
        EXPECT_FALSE(run(std::span(out).first(48), std::span(out).subspan(8, 48)))
            << what << ": partially overlapping buffers";
        EXPECT_TRUE(untouched(out)) << what << ": rejected call wrote output";
    }
}

TEST(Xts, RejectsEqualKeyHalves) {
    Xts::Key512 key{};
    EXPECT_FALSE(Xts::create(key).has_value()) << "zero key";
    for (unsigned i = 0; i < 32; ++i)
        key[i] = key[32 + i] = static_cast<Byte>(3 * i + 1);
    EXPECT_FALSE(Xts::create(key).has_value()) << "equal halves";
    for (auto cipher : backend::ciphers())
        EXPECT_FALSE(Xts::create(key, cipher).has_value()) << backend::name(cipher);
    key[63] ^= 0x80;
    EXPECT_TRUE(Xts::create(key).has_value()) << "halves differing in one bit";
}

// create accepts only 64-byte keys so far, also from a larger buffer, and
// the tweak can come from one.
TEST(Xts, CreateChecksTheKeySizeAndTakesTweaksFromBuffers) {
    std::array<Byte, 90> buffer{};
    for (unsigned i = 0; i < buffer.size(); ++i)
        buffer[i] = static_cast<Byte>(7 * i + 3);
    const auto bytes = std::span<const Byte>(buffer);
    for (const std::size_t size : {0, 32, 48, 63, 65}) {
        EXPECT_FALSE(Xts::create(bytes.first(size)).has_value()) << size << "-byte key";
        EXPECT_FALSE(Xts::create(bytes.first(size), Cipher::portable).has_value())
            << size << "-byte key with an implementation";
    }
    Xts::Key512 key;
    std::copy_n(buffer.begin() + 5, key.size(), key.begin());
    const auto from_array = Xts::create(key);
    const auto from_buffer = Xts::create(bytes.subspan(5, 64));
    ASSERT_TRUE(from_array.has_value());
    ASSERT_TRUE(from_buffer.has_value()) << "64-byte key from part of a buffer";

    std::array<Byte, 40> message{}, expected{}, actual{};
    for (unsigned i = 0; i < message.size(); ++i)
        message[i] = static_cast<Byte>(i);
    Xts::Tweak tweak;
    std::copy_n(buffer.begin() + 70, tweak.size(), tweak.begin());
    EXPECT_TRUE(from_array->encrypt(tweak, message, expected));
    EXPECT_TRUE(from_buffer->encrypt(bytes.subspan<70, 16>(), message, actual));
    EXPECT_EQ(expected, actual) << "key or tweak from a buffer changed the ciphertext";
}

TEST(Xts, CreateSucceedsExactlyForAvailableCiphers) {
    const auto key = test_key();
    for (unsigned value = 0; value <= unsigned(Cipher::wasm_simd128); ++value) {
        const auto cipher = static_cast<Cipher>(value);
        EXPECT_EQ(backend::available(cipher), Xts::create(key, cipher).has_value())
            << backend::name(cipher);
    }
    const auto automatic = Xts::create(key);
    ASSERT_TRUE(automatic.has_value());
    EXPECT_EQ(automatic->cipher(), Gcm(Key256{}).cipher()) << "automatic cipher differs from Gcm's";
    for_each_cipher(key, [](Cipher cipher, const Xts& xts) {
        EXPECT_EQ(xts.cipher(), cipher) << backend::name(cipher);
    });
}

TEST(Xts, CopiesEncryptTheSame) {
    const auto original = Xts::create(test_key());
    ASSERT_TRUE(original.has_value());
    const Data data;
    const auto in = std::span(data.bytes).first(50);
    const auto tweak = Xts::data_unit_tweak(9);
    std::array<Byte, 50> expected, got;
    ASSERT_TRUE(original->encrypt(tweak, in, expected));
    const Xts copy(*original);
    ASSERT_TRUE(copy.encrypt(tweak, in, got));
    EXPECT_EQ(got, expected) << "copy constructor";
    auto other_key = test_key();
    other_key[0] ^= 0xff;
    auto assigned = Xts::create(other_key);
    ASSERT_TRUE(assigned.has_value());
    *assigned = *original;
    ASSERT_TRUE(assigned->encrypt(tweak, in, got));
    EXPECT_EQ(got, expected) << "copy assignment";
}

} // namespace
} // namespace mkv::test
