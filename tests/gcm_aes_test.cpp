// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Tests of the GCM and GMAC code with AES in place of MKV-128, against NIST
// CAVP and Project Wycheproof AES-GCM vectors, in every test engine layout.
#include "aes.hpp"
#include "aes_engines.hpp"
#include "aes_gcm_vectors.hpp"
#include "gcm/state.hpp"
#include "support.hpp"
#include "wycheproof_aes_gcm.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace mkv::test {
namespace {

std::optional<detail::gcm::State> aes_state(std::span<const Byte> key, Layout layout, Ghash ghash) {
    const auto cipher = aes_cipher(key, layout);
    if (!cipher)
        return std::nullopt;
    detail::gcm::State state{};
    state.cipher = *cipher;
    state.ghash_backend = ghash;
    detail::gcm::setup_ghash(state);
    return state;
}

// Calls f(layout, ghash, label) for every engine layout and available GHASH.
template <class F> void for_each_configuration(F f) {
    for (auto layout : layouts)
        for (auto ghash : backend::ghashes())
            if (backend::available(ghash)) {
                std::array<char, 64> label{};
                std::snprintf(label.data(), label.size(), "%s, %.*s", name(layout),
                              int(backend::name(ghash).size()), backend::name(ghash).data());
                f(layout, ghash, label.data());
            }
}

// The test AES itself, against FIPS 197 Appendix C.
TEST(GcmAes, TestAesMatchesFips197) {
    constexpr const char* expected[] = {
        "69c4e0d86a7b0430d8cdb78070b4c55a", "dda97ca4864cdfe06eaf70a0ec0d7191",
        "8ea2b7ca516745bfeafc49904b496089"
    };
    std::array<Byte, 32> key;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i);
    const auto plaintext = hex_array<16>("00112233445566778899aabbccddeeff");
    for (unsigned i = 0; i < 3; ++i) {
        aes::Schedule schedule;
        ASSERT_TRUE(aes::expand(std::span<const Byte>(key).first(16 + 8 * i), schedule));
        EXPECT_TRUE(
            std::ranges::equal(aes::encrypt(schedule, plaintext), hex_array<16>(expected[i])))
            << "AES-" << 128 + 64 * i;
    }
}

// Seals and opens every vector in every configuration, or checks that
// opening rejects it without writing output.
void expect_vectors(std::span<const AesGcmVector> vectors) {
    constexpr std::size_t max_size = wycheproof_max_message;
    static_assert(max_size >= wycheproof_max_aad);
    for (const auto& vector : vectors) {
        std::array<Byte, 32> key_bytes;
        static std::array<Byte, max_size> plaintext, ciphertext, aad;
        const auto key = hex(vector.key, key_bytes);
        const auto nonce = hex_array<12>(vector.iv);
        const auto pt = hex(vector.plaintext, plaintext);
        const auto ct = hex(vector.ciphertext, ciphertext);
        const auto associated = hex(vector.aad, aad);
        const auto tag = hex_array<16>(vector.tag);
        for_each_configuration([&](Layout layout, Ghash ghash, const char* label) {
            const auto state = aes_state(key, layout, ghash);
            ASSERT_TRUE(state.has_value()) << vector.name;
            static std::array<Byte, max_size> out;
            out.fill(0xa5);
            const auto output = std::span<Byte>(out).first(ct.size());
            if (vector.valid) {
                const auto sealed = detail::gcm::seal(*state, nonce, pt, output, associated);
                ASSERT_TRUE(sealed.has_value()) << vector.name << ", " << label;
                EXPECT_TRUE(std::ranges::equal(output, ct)) << vector.name << ", " << label;
                EXPECT_EQ(*sealed, tag) << vector.name << ", " << label;
                out.fill(0xa5);
                EXPECT_TRUE(detail::gcm::open(*state, nonce, ct, tag, output, associated))
                    << vector.name << ", " << label;
                EXPECT_TRUE(std::ranges::equal(output, pt)) << vector.name << ", " << label;
            } else {
                EXPECT_FALSE(detail::gcm::open(*state, nonce, ct, tag, output, associated))
                    << vector.name << ", " << label;
                EXPECT_TRUE(std::all_of(out.begin(), out.end(), [](Byte x) { return x == 0xa5; }))
                    << vector.name << ", " << label << ": rejection wrote output";
            }
        });
    }
}

TEST(GcmAes, MatchesNistVectors) { expect_vectors(aes_gcm_vectors); }

TEST(GcmAes, MatchesWycheproofVectors) { expect_vectors(wycheproof_aes_gcm_vectors); }

// GMAC is GCM without plaintext, so the vectors with an empty plaintext are
// GMAC vectors.
void expect_gmac_vectors(std::span<const AesGcmVector> vectors) {
    unsigned checked = 0;
    for (const auto& vector : vectors) {
        if (*vector.plaintext || !vector.valid)
            continue;
        std::array<Byte, 32> key_bytes;
        static std::array<Byte, wycheproof_max_aad> aad;
        const auto key = hex(vector.key, key_bytes);
        const auto nonce = hex_array<12>(vector.iv);
        const auto data = hex(vector.aad, aad);
        const auto tag = hex_array<16>(vector.tag);
        for_each_configuration([&](Layout layout, Ghash ghash, const char* label) {
            const auto state = aes_state(key, layout, ghash);
            ASSERT_TRUE(state.has_value()) << vector.name;
            EXPECT_EQ(detail::gcm::gmac(*state, nonce, data), tag)
                << vector.name << ", " << label << ": GMAC tag";
        });
        ++checked;
    }
    EXPECT_GT(checked, 0u) << "no vectors without plaintext";
}

TEST(GcmAes, GmacMatchesNistVectorsWithoutPlaintext) { expect_gmac_vectors(aes_gcm_vectors); }

TEST(GcmAes, GmacMatchesWycheproofVectorsWithoutPlaintext) {
    expect_gmac_vectors(wycheproof_aes_gcm_vectors);
}

// Longer records cross many batches of each width. Every layout must agree
// with the block-only engine, which the vectors above check directly.
TEST(GcmAes, BatchedEnginesMatchBlockEngineOnLongRecords) {
    std::array<Byte, 32> key{};
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(3 * i + 1);
    static std::array<Byte, 700> input, expected, output;
    static std::array<Byte, 40> aad;
    for (unsigned i = 0; i < input.size(); ++i)
        input[i] = static_cast<Byte>(i * 29 + (i >> 4));
    for (unsigned i = 0; i < aad.size(); ++i)
        aad[i] = static_cast<Byte>(i * 7);
    const auto reference = aes_state(key, Layout::block_only, Ghash::portable);
    ASSERT_TRUE(reference.has_value());
    for (unsigned size = 0; size <= input.size(); size += 13) {
        const detail::Iv96 nonce{
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, static_cast<Byte>(size >> 8), static_cast<Byte>(size)
        };
        const auto message = std::span<const Byte>(input).first(size);
        const auto associated = std::span<const Byte>(aad).first(size % aad.size());
        const auto want = std::span<Byte>(expected).first(size);
        const auto expected_tag = detail::gcm::seal(*reference, nonce, message, want, associated);
        ASSERT_TRUE(expected_tag.has_value());
        for_each_configuration([&](Layout layout, Ghash ghash, const char* label) {
            const auto state = aes_state(key, layout, ghash);
            ASSERT_TRUE(state.has_value());
            const auto got = std::span<Byte>(output).first(size);
            EXPECT_EQ(detail::gcm::seal(*state, nonce, message, got, associated), expected_tag)
                << label << ", size " << size;
            EXPECT_TRUE(std::ranges::equal(got, want)) << label << ", size " << size;
            EXPECT_TRUE(detail::gcm::open(*state, nonce, want, *expected_tag, got, associated))
                << label << ", size " << size;
            EXPECT_TRUE(std::ranges::equal(got, message)) << label << ", size " << size;
        });
    }
}

} // namespace
} // namespace mkv::test
