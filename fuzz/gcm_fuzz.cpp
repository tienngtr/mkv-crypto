// SPDX-License-Identifier: MIT
// Differential fuzzer for GCM. Every available implementation must produce
// the portable ciphertext and tag, open its own output, and reject a forgery
// without writing plaintext.
//
// Input layout: 32-byte key, 12-byte nonce, then bytes choosing the AAD
// length, the message length (up to 4,200), the buffer alignment and the
// forged bit, then the AAD followed by message bytes. The message repeats
// the remaining input to reach its length, so that SIMD batch and tail
// sizes are reached quickly.

#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <span>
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
}
} // namespace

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
    for (auto cipher : backend::ciphers())
        for (auto ghash : backend::ghashes())
            if (backend::available(cipher) && backend::available(ghash))
                check(*Gcm::create(in.key, cipher, ghash), in, expected, *expected_tag);
    return 0;
}
