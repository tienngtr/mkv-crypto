// SPDX-License-Identifier: MIT
#include "support.hpp"

#include <gtest/gtest.h>

#include <algorithm>

namespace mkv::test {
namespace {

bool listed(std::span<const Cipher> list, Cipher value) {
    return std::find(list.begin(), list.end(), value) != list.end();
}

bool listed(std::span<const Ghash> list, Ghash value) {
    return std::find(list.begin(), list.end(), value) != list.end();
}

TEST(Backend, ListsStartWithPortable) {
    ASSERT_FALSE(backend::ciphers().empty());
    ASSERT_FALSE(backend::ghashes().empty());
    EXPECT_EQ(backend::ciphers().front(), Cipher::portable);
    EXPECT_EQ(backend::ghashes().front(), Ghash::portable);
}

TEST(Backend, AutomaticResolvesToAvailableImplementations) {
    const Gcm gcm(Key256{});
    EXPECT_NE(gcm.cipher(), Cipher::automatic);
    EXPECT_NE(gcm.ghash(), Ghash::automatic);
    EXPECT_TRUE(backend::available(gcm.cipher()));
    EXPECT_TRUE(backend::available(gcm.ghash()));
}

TEST(Backend, AutomaticPortableGhashUsesMultiplicationsOnlyOnKnownTargets) {
#if defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64) ||         \
    defined(__wasm__)
    constexpr auto portable = Ghash::portable_mul;
#else
    constexpr auto portable = Ghash::portable;
#endif
    const Gcm gcm(Key256{});
    if (gcm.ghash() == Ghash::portable || gcm.ghash() == Ghash::portable_mul)
        EXPECT_EQ(gcm.ghash(), portable)
            << "automatic dispatch picked the wrong portable GHASH for this target";
}

TEST(Backend, CreateSucceedsExactlyForAvailableCiphers) {
    for (unsigned value = 0; value <= unsigned(Cipher::wasm_simd128); ++value) {
        const auto cipher = static_cast<Cipher>(value);
        EXPECT_NE(backend::name(cipher), "unknown") << value;
        EXPECT_TRUE(cipher == Cipher::automatic || listed(backend::ciphers(), cipher) ||
                    !backend::available(cipher))
            << backend::name(cipher);
        EXPECT_EQ(backend::available(cipher),
                  Gcm::create(Key256{}, cipher, Ghash::portable).has_value())
            << backend::name(cipher);
    }
}

TEST(Backend, CreateSucceedsExactlyForAvailableGhashes) {
    for (unsigned value = 0; value <= unsigned(Ghash::wasm_simd128); ++value) {
        const auto ghash = static_cast<Ghash>(value);
        EXPECT_NE(backend::name(ghash), "unknown") << value;
        EXPECT_TRUE(ghash == Ghash::automatic || listed(backend::ghashes(), ghash) ||
                    !backend::available(ghash))
            << backend::name(ghash);
        EXPECT_EQ(backend::available(ghash),
                  Gcm::create(Key256{}, Cipher::portable, ghash).has_value())
            << backend::name(ghash);
    }
}

TEST(Backend, CreatedObjectReportsRequestedImplementations) {
    for_each_backend(Key256{}, [](Cipher cipher, Ghash ghash, const Gcm& gcm) {
        EXPECT_EQ(gcm.cipher(), cipher) << Label(cipher, ghash).c_str();
        EXPECT_EQ(gcm.ghash(), ghash) << Label(cipher, ghash).c_str();
    });
}

} // namespace
} // namespace mkv::test
