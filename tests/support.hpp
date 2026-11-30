// SPDX-License-Identifier: MIT
#ifndef INCLUDED_SUPPORT_HPP_r4Kd9w
#define INCLUDED_SUPPORT_HPP_r4Kd9w
// Helpers shared by the tests. Tests use only the part of the GoogleTest API
// that maps onto other runners such as Zephyr's Ztest: TEST, TEST_F and the
// EXPECT_ and ASSERT_ macros for booleans, equality and comparisons. They
// avoid the heap and iostreams so that they can also run on microcontrollers.

#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>

#include <array>
#include <cstddef>
#include <optional>
#include <span>
#include <string_view>

namespace mkv::test {

using backend::Cipher;
using backend::Ghash;
using Nonce = Gcm::Nonce;
using Tag = Gcm::Tag;

// Decodes lowercase hex into out and returns the decoded prefix.
inline std::span<const Byte> hex(std::string_view input, std::span<Byte> out) {
    const auto digit = [](char c) { return static_cast<Byte>(c <= '9' ? c - '0' : c - 'a' + 10); };
    const auto size = input.size() / 2;
    for (std::size_t i = 0; i < size && i < out.size(); ++i)
        out[i] = static_cast<Byte>(16 * digit(input[2 * i]) + digit(input[2 * i + 1]));
    return out.first(size < out.size() ? size : out.size());
}

template <std::size_t N> std::array<Byte, N> hex_array(std::string_view input) {
    std::array<Byte, N> out{};
    hex(input, out);
    return out;
}

template <class A, class B> bool same_bytes(const A& a, const B& b) {
    const std::span<const Byte> left(a), right(b);
    if (left.size() != right.size())
        return false;
    for (std::size_t i = 0; i < left.size(); ++i)
        if (left[i] != right[i])
            return false;
    return true;
}

// A readable label for failure messages, such as "x86-avx2-prefix+x86-pclmul".
struct Label {
    std::array<char, 64> text{};

    Label(Cipher cipher, Ghash ghash) {
        std::size_t n = 0;
        for (auto part : {backend::name(cipher), std::string_view("+"), backend::name(ghash)})
            for (char c : part)
                if (n + 1 < text.size())
                    text[n++] = c;
    }

    const char* c_str() const { return text.data(); }
};

// Calls f(cipher, ghash, gcm) for every available implementation pair of this
// build and machine, keyed with key. Returns the number of pairs.
template <class F> unsigned for_each_backend(const Key256& key, F f) {
    unsigned count = 0;
    for (auto cipher : backend::ciphers())
        for (auto ghash : backend::ghashes()) {
            if (!backend::available(cipher) || !backend::available(ghash))
                continue;
            const auto gcm = Gcm::create(key, cipher, ghash);
            if (gcm)
                f(cipher, ghash, *gcm);
            ++count;
        }
    return count;
}

} // namespace mkv::test

#endif // INCLUDED_SUPPORT_HPP_r4Kd9w
