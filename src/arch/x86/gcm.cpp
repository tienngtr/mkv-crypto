// SPDX-License-Identifier: MIT
// GCM batching for the x86-64 SIMD ciphers. Compiled for baseline x86-64;
// the kernels it calls are selected only after runtime detection.
#include "arch/x86/gcm.hpp"
#include "arch/x86/kernels.hpp"
#include "common/compiler.hpp"

#include <algorithm>
#include <emmintrin.h>

namespace mkv::detail::x86 {
namespace {
using backend::Cipher;
using Bulk = void (*)(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                      const Byte*) noexcept;

void xor_bytes(Byte* out, const Byte* in, const Byte* stream, std::size_t size) noexcept {
    std::size_t i = 0;
    for (; i + 16 <= size; i += 16) {
        const auto x = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + i)) ^
                       _mm_loadu_si128(reinterpret_cast<const __m128i*>(stream + i));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + i), x);
    }
    for (; i < size; ++i)
        out[i] = in[i] ^ stream[i];
}

bool tag_matches(__m128i expected, const Gcm::Tag& tag) noexcept {
    const auto received = _mm_loadu_si128(reinterpret_cast<const __m128i*>(tag.data()));
    return _mm_movemask_epi8(_mm_cmpeq_epi8(expected, received)) == 0xffff;
}

Bulk bulk_kernel(Cipher cipher) noexcept {
    switch (cipher) {
    case Cipher::x86_avx2:
        return avx2_ctr32;
    case Cipher::x86_avx2_prefix:
        return avx2_prefix_ctr32;
    case Cipher::x86_gfni:
    case Cipher::x86_avx512_vbmi:
        return gfni_prefix_ctr32;
    default:
        return nullptr;
    }
}
} // namespace

void gcm_ctr(const GcmState& state, const Iv96& nonce, CtrRun& run) noexcept {
    // Work on local copies: stores through the byte pointers may alias the
    // run, which would otherwise force reloads and block vectorization.
    auto [in, out, size, counter, tag_mask] = run;
    auto blocks = (size + 15) / 16;
    constexpr unsigned sse_threshold = 6;
    if (blocks < sse_threshold)
        return;
    const auto* keys = state.keys.data();
    const auto bulk = bulk_kernel(state.cipher);
    const bool cached = state.cipher != Cipher::x86_avx2;
    const auto narrow = cached ? ssse3_prefix_ctr16 : ssse3_ctr16;
    const auto prefix = cached ? prepare_prefix(keys, nonce) : Block{};
    const bool wide = state.cipher == Cipher::x86_avx512_vbmi;
    const auto batch_width = [&](std::size_t count) {
        if (wide && count > 32)
            return 64u;
        return bulk && count > 16 ? 32u : 16u;
    };
    // Start at J0 when a spare lane lets sealing use the same number of
    // SIMD batches. Opening computes J0 separately to keep rejection fast.
    const unsigned period = wide ? 64 : bulk ? 32 : 16;
    const auto tail = blocks % period;
    bool include_tag = tag_mask && tail >= sse_threshold && tail < batch_width(tail);
    std::array<Byte, 1024> stream;
    while (blocks >= sse_threshold) {
        const auto width = batch_width(blocks);
        const auto generate = width == 64 ? vbmi_prefix_ctr64 : width == 32 ? bulk : narrow;
        const unsigned skip = include_tag ? 16 : 0;
        const auto chunk = std::min(size, 16 * std::size_t(width) - skip);
        if (chunk == width * 16) {
            generate(keys, nonce, prefix, counter, out, in);
        } else {
            generate(keys, nonce, prefix, counter - include_tag, stream.data(), nullptr);
            if (include_tag) {
                std::copy_n(stream.data(), 16, tag_mask->data());
                include_tag = false;
                tag_mask = nullptr;
            }
            for (std::size_t i = 0; i < chunk; ++i)
                out[i] = in[i] ^ stream[skip + i];
        }
        size -= chunk;
        if (!size)
            break;
        counter += static_cast<std::uint32_t>(chunk / 16);
        in += chunk;
        out += chunk;
        blocks -= chunk / 16;
    }
    run = {in, out, size, counter, tag_mask};
}

OpenResult gcm_open_avx2_prefix(const GcmState& state, const Iv96& nonce, std::span<const Byte> aad,
                                const Byte* ciphertext, Byte* plaintext, std::size_t size,
                                const Gcm::Tag& tag) noexcept {
    if (size < 16 * 16)
        return OpenResult::not_handled;
    const auto* keys = state.keys.data();
    const auto hash = gcm_authenticate(state, aad, ciphertext, size);
    const auto hash_vector = _mm_loadu_si128(reinterpret_cast<const __m128i*>(hash.data()));
#ifdef MKV_GCM_FAST_REJECT
    // A forged packet costs only GHASH and one block in this build.
    const auto j0 = state.block(keys, counter_block(nonce, 1));
    const auto mask = _mm_loadu_si128(reinterpret_cast<const __m128i*>(j0.data()));
    if (!tag_matches(hash_vector ^ mask, tag))
        return OpenResult::rejected;
#endif
    alignas(32) std::uint32_t wide[16 * round_keys];
    avx2_wide_keys(keys, wide);
    const auto prefix = prepare_prefix(keys, nonce);
    alignas(32) std::array<Byte, 512> stream;
#ifdef MKV_GCM_FAST_REJECT
    constexpr bool good = true;
    constexpr std::size_t first = 0;
    std::uint32_t counter = 2;
#else
    // The first batch holds E(J0) and 31 payload keystream blocks.
    avx2_wide_ctr32(wide, prefix, 1, stream.data(), nullptr);
    const auto mask = _mm_load_si128(reinterpret_cast<const __m128i*>(stream.data()));
    const bool good = tag_matches(hash_vector ^ mask, tag);
    constexpr std::size_t first = 16 * 31;
    std::uint32_t counter = 33;
#endif
    if (good) {
        auto chunk = std::min(size, first);
        if constexpr (first != 0)
            xor_bytes(plaintext, ciphertext, stream.data() + 16, chunk);
        for (size -= chunk; size >= 512; size -= 512, counter += 32) {
            ciphertext += chunk;
            plaintext += chunk;
            chunk = 512;
            avx2_wide_ctr32(wide, prefix, counter, plaintext, ciphertext);
        }
        ciphertext += chunk;
        plaintext += chunk;
        if (size > 16 * 4) {
            avx2_wide_ctr32(wide, prefix, counter, stream.data(), nullptr);
            xor_bytes(plaintext, ciphertext, stream.data(), size);
        } else {
            for (; size; counter++) {
                const auto block = state.block(keys, counter_block(nonce, counter));
                chunk = std::min(size, block.size());
                xor_bytes(plaintext, ciphertext, block.data(), chunk);
                ciphertext += chunk;
                plaintext += chunk;
                size -= chunk;
            }
        }
    }
    secure_zero(wide, sizeof(wide));
    secure_zero(stream.data(), stream.size());
    return good ? OpenResult::accepted : OpenResult::rejected;
}
} // namespace mkv::detail::x86
