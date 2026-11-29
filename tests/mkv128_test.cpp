// SPDX-License-Identifier: MIT
#include "mkv128/mkv128.hpp"
#include "support.hpp"

#include <gtest/gtest.h>

namespace mkv::test {
namespace {

// MKV-128-256 block test vector also used by the reference implementation.
TEST(Mkv128, PortableBlockMatchesReferenceVector) {
    Key256 key;
    Block plaintext;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i);
    for (unsigned i = 0; i < plaintext.size(); ++i)
        plaintext[i] = static_cast<Byte>(255 - 17 * i);
    detail::Schedule keys;
    detail::expand(key, keys.data(), detail::portable_twice);
    const auto ciphertext = detail::portable_block(keys.data(), plaintext);
    EXPECT_TRUE(same_bytes(ciphertext, hex_array<16>("893f15625e29414002725c12781a7a34")));
}
} // namespace
} // namespace mkv::test
