// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_FUZZ_INPUT_HPP_Qm3vT8
#define INCLUDED_FUZZ_INPUT_HPP_Qm3vT8
// The input layout and checks shared by the fuzz targets, which all read
// the same layout, so that one target's inputs are valid for the others.
//
// Input layout: 32-byte key, 12-byte nonce, then bytes choosing the AAD
// length, the message length (up to 4,200), the buffer alignment and the
// forged bit, then the AAD followed by message bytes. The message repeats
// the remaining input to reach its length, so that SIMD batch and tail
// sizes are reached quickly.
//
// MKV_FUZZ_REQUIRE lists backend names, separated by spaces, that must be
// available, so that a run fails instead of silently skipping one.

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

namespace mkv::fuzz {

inline void require(bool good) {
    if (!good)
        std::abort();
}

inline bool untouched(std::span<const Byte> bytes) {
    return std::all_of(bytes.begin(), bytes.end(), [](Byte x) { return x == 0x5a; });
}

inline constexpr std::size_t max_message = 4200;

struct Input {
    Key256 key{};
    Gcm::Nonce nonce{};
    std::span<const Byte> aad, message;
    std::uint16_t forged_bit = 0;
    // Backing store for the message, offset to vary its alignment.
    std::vector<Byte> storage;
};

inline bool parse(const Byte* data, std::size_t size, Input& in) {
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

template <class Backend> bool available(std::span<const Backend> list, std::string_view wanted) {
    return std::ranges::any_of(list, [&](Backend candidate) {
        return backend::name(candidate) == wanted && backend::available(candidate);
    });
}

// For LLVMFuzzerInitialize: aborts if a backend in MKV_FUZZ_REQUIRE is
// unavailable, and lists the available ones.
inline void initialize() {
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
}

// The ciphertext of the message under the portable GCM, which fixes the
// keystream of CTR from counter 2 for every mode's checks.
inline std::vector<Byte> portable_gcm_ciphertext(const Input& in, Gcm::Tag* tag = nullptr) {
    const auto portable = Gcm::create(in.key, backend::Cipher::portable, backend::Ghash::portable);
    require(portable.has_value());
    std::vector<Byte> out(in.message.size());
    const auto sealed = portable->seal(in.nonce, in.message, out, in.aad);
    require(sealed.has_value());
    if (tag)
        *tag = *sealed;
    return out;
}

} // namespace mkv::fuzz

#endif // INCLUDED_FUZZ_INPUT_HPP_Qm3vT8
