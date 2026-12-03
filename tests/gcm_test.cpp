// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include "fixtures.hpp"
#include "gcm/state.hpp"
#include "support.hpp"

#include <mkv/gmac.hpp>

#include <gtest/gtest.h>

#include <algorithm>

namespace mkv::test {
namespace {

struct FixtureInputs {
    Key256 key;
    Nonce nonce;
    std::array<Byte, 20> aad;

    FixtureInputs() {
        for (unsigned i = 0; i < key.size(); ++i)
            key[i] = static_cast<Byte>(i);
        for (unsigned i = 0; i < nonce.size(); ++i)
            nonce[i] = static_cast<Byte>(0x20 + i);
        for (unsigned i = 0; i < aad.size(); ++i)
            aad[i] = static_cast<Byte>(0x40 + i);
    }

    std::span<const Byte> aad_for(const Fixture& sample) const {
        return std::span<const Byte>(aad).first(sample.size ? aad.size() : 0);
    }
};

constexpr std::size_t max_fixture = 545;

std::span<Byte> fixture_plaintext(const Fixture& sample, std::array<Byte, max_fixture>& buffer) {
    for (unsigned i = 0; i < sample.size; ++i)
        buffer[i] = static_cast<Byte>(7 + 13 * i);
    return std::span<Byte>(buffer).first(sample.size);
}

TEST(Gcm, SealMatchesReferenceFixtures) {
    const FixtureInputs in;
    for_each_backend(in.key, [&](Cipher cipher, Ghash ghash, const Gcm& gcm) {
        const Label label(cipher, ghash);
        for (const auto& sample : fixtures) {
            std::array<Byte, max_fixture> buffer, expected;
            const auto data = fixture_plaintext(sample, buffer);
            const auto tag = gcm.seal_in_place(in.nonce, data, in.aad_for(sample));
            ASSERT_TRUE(tag.has_value()) << label.c_str() << " size " << sample.size;
            EXPECT_TRUE(std::ranges::equal(data, hex(sample.ciphertext, expected)))
                << label.c_str() << " size " << sample.size;
            EXPECT_TRUE(std::ranges::equal(*tag, hex_array<16>(sample.tag)))
                << label.c_str() << " size " << sample.size;
        }
    });
}

TEST(Gcm, OpenRecoversFixturePlaintextInPlace) {
    const FixtureInputs in;
    for_each_backend(in.key, [&](Cipher cipher, Ghash ghash, const Gcm& gcm) {
        const Label label(cipher, ghash);
        for (const auto& sample : fixtures) {
            std::array<Byte, max_fixture> buffer, plaintext;
            const auto data = std::span<Byte>(buffer).first(sample.size);
            hex(sample.ciphertext, data);
            EXPECT_TRUE(
                gcm.open_in_place(in.nonce, data, hex_array<16>(sample.tag), in.aad_for(sample)))
                << label.c_str() << " size " << sample.size;
            EXPECT_TRUE(std::ranges::equal(data, fixture_plaintext(sample, plaintext)))
                << label.c_str() << " size " << sample.size;
        }
    });
}

TEST(Gcm, RejectsAlteredTagCiphertextAndAadWithoutWriting) {
    const FixtureInputs in;
    for_each_backend(in.key, [&](Cipher cipher, Ghash ghash, const Gcm& gcm) {
        const Label label(cipher, ghash);
        for (const auto& sample : fixtures) {
            std::array<Byte, max_fixture> buffer, original;
            const auto data = std::span<Byte>(buffer).first(sample.size);
            hex(sample.ciphertext, data);
            original = buffer;
            const auto aad = in.aad_for(sample);
            auto tag = hex_array<16>(sample.tag);
            tag.back() ^= 1;
            EXPECT_FALSE(gcm.open_in_place(in.nonce, data, tag, aad))
                << label.c_str() << " forged tag, size " << sample.size;
            EXPECT_EQ(buffer, original) << label.c_str() << " forged tag wrote output";
            tag.back() ^= 1;
            if (sample.size == 0)
                continue;
            data[0] ^= 1;
            auto changed = buffer;
            EXPECT_FALSE(gcm.open_in_place(in.nonce, data, tag, aad))
                << label.c_str() << " altered ciphertext, size " << sample.size;
            EXPECT_EQ(buffer, changed) << label.c_str() << " altered ciphertext wrote output";
            buffer = original;
            EXPECT_FALSE(gcm.open_in_place(in.nonce, data, tag, aad.first(aad.size() - 1)))
                << label.c_str() << " altered AAD, size " << sample.size;
            EXPECT_EQ(buffer, original) << label.c_str() << " altered AAD wrote output";
        }
    });
}

TEST(Gcm, RejectsInvalidBuffers) {
    const Gcm gcm(Key256{});
    const Nonce nonce{};
    std::array<Byte, 64> bytes{};
    const auto whole = std::span<Byte>(bytes);
    EXPECT_FALSE(gcm.seal(nonce, whole.first(32), whole.last(31))) << "mismatched sizes";
    EXPECT_FALSE(gcm.seal(nonce, whole.first(48), whole.last(48))) << "partial overlap";
    EXPECT_FALSE(gcm.open(nonce, whole.first(48), Tag{}, whole.subspan(1, 48)))
        << "partial overlap in open";
    EXPECT_TRUE(gcm.seal(nonce, whole.first(32), whole.last(32))) << "adjacent buffers";
    EXPECT_TRUE(gcm.seal_in_place(nonce, {})) << "empty record";
}

// A record laid out as nonce, ciphertext and tag is sealed and opened with
// spans into it, without copying the nonce or the tag out.
TEST(Gcm, TakesNonceAndTagFromPartsOfARecord) {
    const FixtureInputs inputs;
    const Gcm gcm(inputs.key);
    std::array<Byte, 12 + 40 + 16> record{};
    const auto view = std::span(record);
    std::copy(inputs.nonce.begin(), inputs.nonce.end(), record.begin());
    for (unsigned i = 0; i < 40; ++i)
        record[12 + i] = static_cast<Byte>(3 * i);
    std::array<Byte, 40> plaintext;
    std::copy_n(record.begin() + 12, plaintext.size(), plaintext.begin());

    std::array<Byte, 40> expected{};
    const auto expected_tag = gcm.seal(inputs.nonce, plaintext, expected, inputs.aad);
    const auto tag = gcm.seal_in_place(view.first<12>(), view.subspan(12, 40), inputs.aad);
    ASSERT_TRUE(tag.has_value());
    EXPECT_EQ(tag, expected_tag) << "tag differs with the nonce read from the record";
    EXPECT_TRUE(std::equal(expected.begin(), expected.end(), record.begin() + 12))
        << "ciphertext differs with the nonce read from the record";
    std::copy(tag->begin(), tag->end(), record.end() - 16);

    EXPECT_TRUE(
        gcm.open_in_place(view.first<12>(), view.subspan(12, 40), view.last<16>(), inputs.aad))
        << "the record's own tag was rejected";
    EXPECT_TRUE(std::equal(plaintext.begin(), plaintext.end(), record.begin() + 12))
        << "opening the record did not recover the plaintext";

    const Gmac gmac(inputs.key);
    const auto gmac_tag = gmac.compute(view.first<12>(), view.subspan(12, 40));
    std::copy(gmac_tag.begin(), gmac_tag.end(), record.end() - 16);
    EXPECT_TRUE(gmac.verify(view.first<12>(), view.subspan(12, 40), view.last<16>()))
        << "GMAC rejected its tag read from the record";
}

TEST(Gcm, EnforcesLengthLimits) {
    constexpr std::uint64_t max_payload = (std::uint64_t{0xffffffff} - 1) * 16;
    EXPECT_TRUE(detail::gcm::lengths_valid(0, max_payload));
    EXPECT_FALSE(detail::gcm::lengths_valid(0, max_payload + 1));
    EXPECT_FALSE(detail::gcm::lengths_valid(std::uint64_t{1} << 61, 0));
}

TEST(Gcm, CopiesAreIndependentOfTheirSource) {
    Key256 key{};
    key[0] = 1;
    const Nonce nonce{};
    std::array<Byte, 100> data{};
    std::optional<Gcm> original(std::in_place, key);
    const auto tag = original->seal_in_place(nonce, data);
    ASSERT_TRUE(tag.has_value());
    Gcm copy = *original;
    original.reset();
    EXPECT_TRUE(copy.open_in_place(nonce, data, *tag));
    Gcm assigned(Key256{});
    assigned = copy;
    EXPECT_EQ(assigned.seal_in_place(nonce, data), tag);
}

// Every implementation must agree with the portable one on packets around
// batch and tail boundaries, with unaligned buffers, and must not write
// outside its output.
TEST(Gcm, PacketsMatchPortableImplementation) {
    Key256 key{};
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i * 13 + 71);
    static std::array<Byte, 4098> input;
    static std::array<Byte, 96> aad;
    for (unsigned i = 0; i < input.size(); ++i)
        input[i] = static_cast<Byte>((i * 137) ^ (i >> 3));
    for (unsigned i = 0; i < aad.size(); ++i)
        aad[i] = static_cast<Byte>(i * 19 + 11);
    const auto portable = Gcm::create(key, Cipher::portable, Ghash::portable);
    ASSERT_TRUE(portable.has_value());

    for (unsigned size :
         {1u,    63u,   64u,   65u,   79u,   80u,   81u,   239u,  240u,  241u, 255u, 256u,
          257u,  495u,  496u,  497u,  511u,  512u,  513u,  575u,  576u,  577u, 768u, 1007u,
          1008u, 1009u, 1023u, 1024u, 1025u, 1200u, 1400u, 1536u, 2048u, 4097u}) {
        const auto associated =
            std::span<const Byte>(aad).subspan(1, size == 1400 ? 12 : size % (aad.size() - 1));
        const auto message = std::span<const Byte>(input).subspan(1, size);
        const Nonce nonce{
            0xa5, 0, 0, 0, 0, 0, 0, 0, 0, 0, static_cast<Byte>(size >> 8), static_cast<Byte>(size)
        };
        static std::array<Byte, 4098> expected;
        const auto expected_ciphertext = std::span<Byte>(expected).first(size);
        const auto expected_tag = portable->seal(nonce, message, expected_ciphertext, associated);
        ASSERT_TRUE(expected_tag.has_value());

        const auto check = [&](const char* label, const Gcm& gcm) {
            static std::array<Byte, 4100> ciphertext, plaintext;
            ciphertext.fill(0xb3);
            plaintext.fill(0xc7);
            const auto sealed = std::span<Byte>(ciphertext).subspan(1, size);
            const auto opened = std::span<Byte>(plaintext).subspan(1, size);
            const auto tag = gcm.seal(nonce, message, sealed, associated);
            ASSERT_TRUE(tag.has_value()) << label << " size " << size;
            EXPECT_EQ(*tag, *expected_tag) << label << " size " << size;
            EXPECT_TRUE(std::ranges::equal(sealed, expected_ciphertext))
                << label << " size " << size;
            EXPECT_TRUE(ciphertext[0] == 0xb3 && ciphertext[size + 1] == 0xb3)
                << label << " seal wrote outside, size " << size;
            for (unsigned i = 0; i < tag->size(); ++i) {
                auto forged = *tag;
                forged[i] ^= 1;
                EXPECT_FALSE(gcm.open(nonce, sealed, forged, opened, associated))
                    << label << " forged byte " << i << ", size " << size;
            }
            EXPECT_TRUE(std::all_of(plaintext.begin(), plaintext.begin() + size + 2,
                                    [](Byte x) { return x == 0xc7; }))
                << label << " forgery wrote output, size " << size;
            EXPECT_TRUE(gcm.open(nonce, sealed, *tag, opened, associated))
                << label << " size " << size;
            EXPECT_TRUE(std::ranges::equal(opened, message)) << label << " size " << size;
            EXPECT_TRUE(plaintext[0] == 0xc7 && plaintext[size + 1] == 0xc7)
                << label << " open wrote outside, size " << size;
            EXPECT_TRUE(gcm.open_in_place(nonce, sealed, *tag, associated))
                << label << " in place, size " << size;
            EXPECT_TRUE(std::ranges::equal(sealed, message)) << label << " in place, size " << size;
        };
        check("automatic", Gcm(key));
        for_each_backend(key, [&](Cipher cipher, Ghash ghash, const Gcm& gcm) {
            check(Label(cipher, ghash).c_str(), gcm);
        });
    }
}

// Packets sealed or opened together, with sizes that share a batch, cross
// batch boundaries or fall back to separate calls, must match seal and open.
// Every fourth packet is in place, every third opened packet is forged and
// the last request has mismatched sizes.
TEST(Gcm, ManyMatchesSingleCalls) {
    constexpr unsigned sizes[] = {0,   1,   15,  16,  17,  31,  48,   64,   100,  255, 256, 257,
                                  300, 496, 511, 512, 513, 700, 1007, 1008, 1024, 3,   40};
    constexpr unsigned count = sizeof(sizes) / sizeof(sizes[0]);
    static std::array<std::array<Byte, 1024>, count> input, output, expected;
    std::array<Byte, 40> aad{};
    for (unsigned i = 0; i < aad.size(); ++i)
        aad[i] = static_cast<Byte>(3 * i + 1);
    Key256 key{};
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(11 * i + 5);
    const auto check = [&](const char* label, const Gcm& gcm) {
        std::array<Gcm::SealRequest, count> seals;
        std::array<Gcm::Tag, count> tags;
        for (unsigned j = 0; j < count; ++j) {
            for (unsigned i = 0; i < sizes[j]; ++i)
                input[j][i] = static_cast<Byte>(i * 7 + j);
            Nonce nonce{};
            nonce[0] = static_cast<Byte>(j);
            nonce[11] = static_cast<Byte>(0x40 + j);
            std::copy_n(input[j].data(), sizes[j], output[j].data());
            const auto* source = j % 4 == 3 ? output[j].data() : input[j].data();
            const auto associated = std::span<const Byte>(aad).first(j % aad.size());
            const auto tag = gcm.seal(nonce, std::span(input[j]).first(sizes[j]),
                                      std::span(expected[j]).first(sizes[j]), associated);
            ASSERT_TRUE(tag.has_value()) << label << " size " << sizes[j];
            tags[j] = *tag;
            seals[j] = {nonce, {source, sizes[j]}, {output[j].data(), sizes[j]}, associated};
        }
        seals.back().ciphertext = seals.back().ciphertext.first(sizes[count - 1] - 1);
        EXPECT_EQ(gcm.seal_many(seals), count - 1) << label;
        EXPECT_FALSE(seals.back().tag.has_value()) << label << " mismatched sizes";
        for (unsigned j = 0; j + 1 < count; ++j) {
            EXPECT_EQ(seals[j].tag, tags[j]) << label << " size " << sizes[j];
            EXPECT_TRUE(std::ranges::equal(std::span(output[j]).first(sizes[j]),
                                           std::span(expected[j]).first(sizes[j])))
                << label << " size " << sizes[j];
        }

        std::array<Gcm::OpenRequest, count> opens;
        unsigned authentic = 0;
        for (unsigned j = 0; j < count; ++j) {
            auto tag = tags[j];
            if (j % 3 == 1)
                tag[j % 16] ^= 1;
            const bool in_place = j % 4 == 3;
            if (!in_place)
                output[j].fill(0xc7);
            else
                std::copy_n(expected[j].data(), sizes[j], output[j].data());
            opens[j] = {
                seals[j].nonce,
                {in_place ? output[j].data() : expected[j].data(), sizes[j]},
                tag,
                {output[j].data(), sizes[j]},
                seals[j].aad
            };
            authentic += j % 3 != 1 && j + 1 < count;
        }
        opens.back().plaintext = opens.back().plaintext.first(sizes[count - 1] - 1);
        EXPECT_EQ(gcm.open_many(opens), authentic) << label;
        for (unsigned j = 0; j < count; ++j) {
            const bool forged = j % 3 == 1 || j + 1 == count;
            EXPECT_EQ(opens[j].authentic, !forged) << label << " size " << sizes[j];
            const auto opened = std::span(output[j]).first(sizes[j]);
            if (!forged)
                EXPECT_TRUE(std::ranges::equal(opened, std::span(input[j]).first(sizes[j])))
                    << label << " size " << sizes[j];
            else if (j % 4 != 3)
                EXPECT_TRUE(
                    std::all_of(opened.begin(), opened.end(), [](Byte x) { return x == 0xc7; }))
                    << label << " forgery wrote output, size " << sizes[j];
            else
                EXPECT_TRUE(std::ranges::equal(opened, std::span(expected[j]).first(sizes[j])))
                    << label << " forgery changed data in place, size " << sizes[j];
        }
    };
    check("automatic", Gcm(key));
    for_each_backend(key, [&](Cipher cipher, Ghash ghash, const Gcm& gcm) {
        check(Label(cipher, ghash).c_str(), gcm);
    });
}

// More short packets with long AAD than one chunk of seal_many and
// open_many, whose GHASH inputs take more than one buffer of the chunk:
// AAD and data of up to 161 bytes together, around the limit of a single
// GHASH call. Every fifth opened packet is forged.
TEST(Gcm, ManyMatchesSingleCallsWithLongAad) {
    constexpr unsigned count = 70;
    std::array<Byte, 161> aad;
    for (unsigned i = 0; i < aad.size(); ++i)
        aad[i] = static_cast<Byte>(5 * i + 2);
    std::array<Byte, 64> message;
    for (unsigned i = 0; i < message.size(); ++i)
        message[i] = static_cast<Byte>(9 * i + 4);
    Key256 key{};
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(7 * i + 3);
    for_each_backend(key, [&](Cipher cipher, Ghash ghash, const Gcm& gcm) {
        const Label label(cipher, ghash);
        static std::array<std::array<Byte, 64>, count> sealed, expected, opened;
        std::array<Gcm::SealRequest, count> seals;
        std::array<Gcm::Tag, count> tags;
        for (unsigned j = 0; j < count; ++j) {
            const auto size = j % 65;
            const auto associated = std::span<const Byte>(aad).first(161 - size - j % 2);
            Nonce nonce{};
            nonce[3] = static_cast<Byte>(j);
            const auto plaintext = std::span<const Byte>(message).first(size);
            tags[j] = *gcm.seal(nonce, plaintext, std::span(expected[j]).first(size), associated);
            seals[j] = {nonce, plaintext, std::span(sealed[j]).first(size), associated};
        }
        EXPECT_EQ(gcm.seal_many(seals), count) << label.c_str();
        std::array<Gcm::OpenRequest, count> opens;
        for (unsigned j = 0; j < count; ++j) {
            EXPECT_EQ(seals[j].tag, tags[j])
                << label.c_str() << " tag of packet " << j << " with long AAD";
            EXPECT_TRUE(std::ranges::equal(
                seals[j].ciphertext, std::span(expected[j]).first(seals[j].ciphertext.size())))
                << label.c_str() << " ciphertext of packet " << j << " with long AAD";
            auto tag = tags[j];
            tag[j % 16] ^= j % 5 == 4;
            opens[j] = {
                seals[j].nonce, seals[j].ciphertext, tag,
                std::span(opened[j]).first(seals[j].ciphertext.size()), seals[j].aad
            };
        }
        EXPECT_EQ(gcm.open_many(opens), count - count / 5) << label.c_str();
        for (unsigned j = 0; j < count; ++j) {
            EXPECT_EQ(opens[j].authentic, j % 5 != 4)
                << label.c_str() << " verdict on packet " << j << " with long AAD";
            if (opens[j].authentic)
                EXPECT_TRUE(std::ranges::equal(opens[j].plaintext,
                                               std::span(message).first(opens[j].plaintext.size())))
                    << label.c_str() << " plaintext of packet " << j << " with long AAD";
        }
    });
}

} // namespace
} // namespace mkv::test
