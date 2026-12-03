// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Differential fuzzer for GCM and GMAC. Every available implementation must
// produce the portable ciphertext and tag, open its own output, and reject
// a forgery without writing plaintext. The message is also split into
// packets for seal_many and open_many, which must match separate calls.
// GMAC of the message must match GCM's tag with the message as AAD. The
// input layout is in fuzz_input.hpp; the seed corpus in fuzz/corpus/gcm is
// replayed as a test by replay.cpp.

#include "fuzz_input.hpp"

#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>
#include <mkv/gmac.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace {

using namespace mkv;
using namespace mkv::fuzz;

void check(const Gcm& gcm, const Input& in, std::span<const Byte> expected,
           const Gcm::Tag& expected_tag) {
    const auto size = in.message.size();
    std::vector<Byte> sealed(size), opened(size, 0x5a);
    const auto tag = gcm.seal(in.nonce, in.message, sealed, in.aad);
    require(tag && *tag == expected_tag && std::ranges::equal(sealed, expected));

    require(gcm.open(in.nonce, sealed, *tag, opened, in.aad));
    require(std::ranges::equal(opened, in.message));

    // Flip one bit of the tag or ciphertext and expect rejection with the
    // output untouched.
    auto forged_tag = *tag;
    auto forged = sealed;
    const auto bits = 8 * (tag->size() + size);
    const auto bit = in.forged_bit % bits;
    if (bit < 8 * tag->size())
        forged_tag[bit / 8] ^= static_cast<Byte>(1u << (bit % 8));
    else
        forged[bit / 8 - tag->size()] ^= static_cast<Byte>(1u << (bit % 8));
    std::fill(opened.begin(), opened.end(), 0x5a);
    require(!gcm.open(in.nonce, forged, forged_tag, opened, in.aad));
    require(untouched(opened));

    // In-place sealing and opening must match the disjoint results.
    std::vector<Byte> buffer(in.message.begin(), in.message.end());
    require(gcm.seal_in_place(in.nonce, buffer, in.aad) == tag);
    require(std::ranges::equal(buffer, expected));
    require(gcm.open_in_place(in.nonce, buffer, *tag, in.aad));
    require(std::ranges::equal(buffer, in.message));

    // The message as packets of one size, at most 64 of them, each with its
    // own nonce. One packet's tag is forged for open_many.
    const auto piece = std::max<std::size_t>(1 + in.forged_bit % 300, (size + 63) / 64);
    std::vector<Gcm::SealRequest> seals;
    std::vector<Gcm::Tag> tags;
    std::vector<Byte> many(size), single(size), plain(size, 0x5a);
    for (std::size_t offset = 0, k = 0; offset < size || k == 0; offset += piece, ++k) {
        const auto n = std::min(piece, size - offset);
        auto nonce = in.nonce;
        nonce[11] ^= static_cast<Byte>(k);
        const auto part = in.message.subspan(offset, n);
        seals.push_back({nonce, part, std::span(many).subspan(offset, n), in.aad});
        const auto part_tag = gcm.seal(nonce, part, std::span(single).subspan(offset, n), in.aad);
        require(part_tag.has_value());
        tags.push_back(*part_tag);
        if (size == 0)
            break;
    }
    require(gcm.seal_many(seals) == seals.size());
    require(std::ranges::equal(many, single));
    std::vector<Gcm::OpenRequest> opens;
    const auto forged_packet = in.forged_bit % seals.size();
    for (std::size_t k = 0; k < seals.size(); ++k) {
        require(seals[k].tag == tags[k]);
        const auto offset = static_cast<std::size_t>(seals[k].ciphertext.data() - many.data());
        auto packet_tag = tags[k];
        if (k == forged_packet)
            packet_tag[in.forged_bit % 16] ^= 1;
        opens.push_back(
            {seals[k].nonce, seals[k].ciphertext, packet_tag,
             std::span(plain).subspan(offset, seals[k].ciphertext.size()), in.aad});
    }
    require(gcm.open_many(opens) == opens.size() - 1);
    for (std::size_t k = 0; k < opens.size(); ++k) {
        require(opens[k].authentic == (k != forged_packet));
        const auto& out = opens[k].plaintext;
        if (k == forged_packet)
            require(untouched(out));
        else
            require(std::ranges::equal(out, seals[k].plaintext));
    }
}

void check_gmac(const Gmac& gmac, const Input& in, const Gmac::Tag& expected) {
    require(gmac.compute(in.nonce, in.message) == expected);
    require(gmac.verify(in.nonce, in.message, expected));
    auto forged = expected;
    forged[in.forged_bit / 8 % 16] ^= static_cast<Byte>(1u << (in.forged_bit % 8));
    require(!gmac.verify(in.nonce, in.message, forged));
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
    Gcm::Tag expected_tag;
    const auto expected = portable_gcm_ciphertext(in, &expected_tag);

    check(Gcm(in.key), in, expected, expected_tag);
    // Every pair of implementations, except that the portable cipher, which
    // takes most of the time, is checked with the portable GHASH only.
    for (auto cipher : backend::ciphers())
        for (auto ghash : backend::ghashes())
            if (backend::available(cipher) && backend::available(ghash) &&
                (cipher != backend::Cipher::portable || ghash == backend::Ghash::portable))
                check(*Gcm::create(in.key, cipher, ghash), in, expected, expected_tag);

    // GMAC against GCM's tag of no plaintext, with the same pairs.
    const auto portable = Gcm::create(in.key, backend::Cipher::portable, backend::Ghash::portable);
    const auto expected_gmac = portable->seal(in.nonce, {}, {}, in.message);
    require(expected_gmac.has_value());
    check_gmac(Gmac(in.key), in, *expected_gmac);
    for (auto cipher : backend::ciphers())
        for (auto ghash : backend::ghashes())
            if (backend::available(cipher) && backend::available(ghash) &&
                (cipher != backend::Cipher::portable || ghash == backend::Ghash::portable))
                check_gmac(*Gmac::create(in.key, cipher, ghash), in, *expected_gmac);
    return 0;
}
