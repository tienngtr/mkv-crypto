// SPDX-License-Identifier: MIT
// Differential fuzzer for GCM. Every available implementation must produce
// the portable ciphertext and tag, open its own output, and reject a forgery
// without writing plaintext. The message is also split into packets for
// seal_many and open_many, which must match separate calls.
//
// Input layout: 32-byte key, 12-byte nonce, then bytes choosing the AAD
// length, the message length (up to 4,200), the buffer alignment and the
// forged bit, then the AAD followed by message bytes. The message repeats
// the remaining input to reach its length, so that SIMD batch and tail
// sizes are reached quickly.
//
// MKV_FUZZ_REQUIRE lists backend names, separated by spaces, that must be
// available, so that a run fails instead of silently skipping one. The
// seed corpus in fuzz/corpus/gcm is replayed as a test by replay.cpp.

#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <string_view>
#include <vector>

namespace {

using namespace mkv;

void require(bool good) {
    if (!good)
        std::abort();
}

constexpr std::size_t max_message = 4200;

struct Input {
    Key256 key{};
    Gcm::Nonce nonce{};
    std::span<const Byte> aad, message;
    std::uint16_t forged_bit = 0;
    // Backing store for the message, offset to vary its alignment.
    std::vector<Byte> storage;
};

bool parse(const Byte* data, std::size_t size, Input& in) {
    constexpr std::size_t header = 32 + 12 + 1 + 2 + 1 + 2;
    if (size < header)
        return false;
    std::memcpy(in.key.data(), data, 32);
    std::memcpy(in.nonce.data(), data + 32, 12);
    const std::size_t aad_size = std::min<std::size_t>(data[44], size - header);
    const std::size_t message_size = (data[45] | data[46] << 8) % (max_message + 1);
    const std::size_t offset = data[47] % 64;
    in.forged_bit = static_cast<std::uint16_t>(data[48] | data[49] << 8);
    in.aad = {data + header, aad_size};
    const auto source = std::span<const Byte>(data + header + aad_size, size - header - aad_size);
    in.storage.assign(offset + message_size, 0);
    for (std::size_t i = 0; i < message_size && !source.empty(); ++i)
        in.storage[offset + i] = source[i % source.size()];
    in.message = std::span<const Byte>(in.storage).subspan(offset);
    return true;
}

void check(const Gcm& gcm, const Input& in, std::span<const Byte> expected,
           const Gcm::Tag& expected_tag) {
    const auto size = in.message.size();
    std::vector<Byte> sealed(size), opened(size, 0x5a);
    const auto tag = gcm.seal(in.nonce, in.message, sealed, in.aad);
    require(tag && *tag == expected_tag && std::ranges::equal(sealed, expected));

    require(gcm.open(in.nonce, sealed, opened, *tag, in.aad));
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
    require(!gcm.open(in.nonce, forged, opened, forged_tag, in.aad));
    require(std::all_of(opened.begin(), opened.end(), [](Byte x) { return x == 0x5a; }));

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
        opens.push_back({seals[k].nonce, seals[k].ciphertext,
                         std::span(plain).subspan(offset, seals[k].ciphertext.size()), packet_tag,
                         in.aad});
    }
    require(gcm.open_many(opens) == opens.size() - 1);
    for (std::size_t k = 0; k < opens.size(); ++k) {
        require(opens[k].authentic == (k != forged_packet));
        const auto& out = opens[k].plaintext;
        if (k == forged_packet)
            require(std::all_of(out.begin(), out.end(), [](Byte x) { return x == 0x5a; }));
        else
            require(std::ranges::equal(out, seals[k].plaintext));
    }
}

template <class Backend> bool available(std::span<const Backend> list, std::string_view wanted) {
    return std::ranges::any_of(list, [&](Backend candidate) {
        return backend::name(candidate) == wanted && backend::available(candidate);
    });
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    const char* names = std::getenv("MKV_FUZZ_REQUIRE");
    for (std::string_view rest = names ? names : ""; !rest.empty();) {
        const auto end = std::min(rest.find(' '), rest.size());
        const auto wanted = rest.substr(0, end);
        rest.remove_prefix(std::min(end + 1, rest.size()));
        if (wanted.empty() || available(backend::ciphers(), wanted) ||
            available(backend::ghashes(), wanted))
            continue;
        std::fprintf(stderr, "required backend unavailable: %.*s\n", int(wanted.size()),
                     wanted.data());
        std::abort();
    }
    for (auto cipher : backend::ciphers())
        if (backend::available(cipher))
            std::fprintf(stderr, "cipher %.*s\n", int(backend::name(cipher).size()),
                         backend::name(cipher).data());
    for (auto ghash : backend::ghashes())
        if (backend::available(ghash))
            std::fprintf(stderr, "ghash %.*s\n", int(backend::name(ghash).size()),
                         backend::name(ghash).data());
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    Input in;
    if (!parse(data, size, in))
        return 0;
    const auto portable = Gcm::create(in.key, backend::Cipher::portable, backend::Ghash::portable);
    require(portable.has_value());
    std::vector<Byte> expected(in.message.size());
    const auto expected_tag = portable->seal(in.nonce, in.message, expected, in.aad);
    require(expected_tag.has_value());

    check(Gcm(in.key), in, expected, *expected_tag);
    // Every pair of implementations, except that the portable cipher, which
    // takes most of the time, is checked with the portable GHASH only.
    for (auto cipher : backend::ciphers())
        for (auto ghash : backend::ghashes())
            if (backend::available(cipher) && backend::available(ghash) &&
                (cipher != backend::Cipher::portable || ghash == backend::Ghash::portable))
                check(*Gcm::create(in.key, cipher, ghash), in, expected, *expected_tag);
    return 0;
}
