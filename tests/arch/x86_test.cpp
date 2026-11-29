// SPDX-License-Identifier: MIT
// Direct checks of the x86 kernels against the portable MKV-128 code.
#include "arch/x86/kernels.hpp"
#include "support.hpp"

#include <gtest/gtest.h>

namespace mkv::test {
namespace {

TEST(X86, Ssse3BlockWithFoldedKeysMatchesReferenceVector) {
    if (!backend::available(Cipher::x86_ssse3))
        GTEST_SKIP() << "SSSE3 unavailable";
    Key256 key;
    Block plaintext;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i);
    for (unsigned i = 0; i < plaintext.size(); ++i)
        plaintext[i] = static_cast<Byte>(255 - 17 * i);
    detail::Schedule keys;
    detail::expand(key, keys.data(), detail::ssse3_twice);
    detail::fold_box_constant(keys.data());
    const auto ciphertext = detail::ssse3_block(keys.data(), plaintext);
    EXPECT_TRUE(same_bytes(ciphertext, hex_array<16>("893f15625e29414002725c12781a7a34")));
}

TEST(X86, Avx2SboxMatchesDefinition) {
    if (!backend::available(Cipher::x86_avx2))
        GTEST_SKIP() << "AVX2 unavailable";
    EXPECT_TRUE(detail::avx2_sbox_selftest());
}

// Each SIMD lane must match the portable block on the same counter,
// including carries across the counter bytes.
TEST(X86, CtrLanesMatchPortableBlocks) {
    Key256 key;
    Nonce nonce;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i);
    for (unsigned i = 0; i < nonce.size(); ++i)
        nonce[i] = static_cast<Byte>(0x20 + i);
    detail::Schedule keys, canonical;
    detail::expand(key, keys.data(), detail::ssse3_twice);
    detail::fold_box_constant(keys.data());
    detail::expand(key, canonical.data(), detail::portable_twice);

    struct Kernel {
        Cipher cipher;
        unsigned width;
        void (*run)(const Block*, const detail::Iv96&, const Block&, std::uint32_t, Byte*,
                    const Byte*) noexcept;
    };
    const Kernel kernels[] = {
        {Cipher::x86_ssse3, 16, detail::ssse3_prefix_ctr16},
        {Cipher::x86_avx2, 32, detail::avx2_ctr32},
        {Cipher::x86_avx2_prefix, 32, detail::avx2_prefix_ctr32},
        {Cipher::x86_gfni, 32, detail::gfni_prefix_ctr32},
        {Cipher::x86_avx512_vbmi, 64, detail::vbmi_prefix_ctr64},
    };
    for (const auto& kernel : kernels) {
        if (!backend::available(kernel.cipher))
            continue;
        const auto prefix = detail::prepare_prefix(keys.data(), nonce);
        static std::array<Byte, 1024> output;
        for (std::uint32_t first : {1u, 0xf0u, 0xfff0u, 0xfffff0u, 0xffffffe0u}) {
            kernel.run(keys.data(), nonce, prefix, first, output.data(), nullptr);
            for (unsigned i = 0; i < kernel.width; ++i) {
                const auto expected = detail::portable_block(
                    canonical.data(), detail::counter_block(nonce, first + i));
                EXPECT_TRUE(same_bytes(expected, std::span(output).subspan(16 * i, 16)))
                    << backend::name(kernel.cipher) << " counter " << first << " lane " << i;
            }
        }
    }
}
} // namespace
} // namespace mkv::test
