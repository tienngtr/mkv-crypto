// SPDX-License-Identifier: MIT
// Tests of the GCM code with AES in place of MKV-128, against NIST CAVP and
// Project Wycheproof AES-GCM vectors. Test engines built from the portable
// AES declare small CTR batch widths and a fast open path, so the batching,
// tail, spare-lane E(J0) and fast open logic all run on these vectors.
#include "aes.hpp"
#include "aes_gcm_vectors.hpp"
#include "gcm/state.hpp"
#include "support.hpp"
#include "wycheproof_aes_gcm.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace mkv::test {
namespace {

template <unsigned Rounds> Block aes_block(const Block* keys, Block in) noexcept {
    aes::Schedule schedule;
    schedule.rounds = Rounds;
    std::copy_n(keys, Rounds + 1, schedule.keys.begin());
    return aes::encrypt(schedule, in);
}

template <unsigned Rounds, unsigned Width>
void aes_batch(const Block* keys, const detail::Iv96& nonce, const Block&, std::uint32_t counter,
               Byte* out, const Byte* in) noexcept {
    for (unsigned i = 0; i < Width; ++i) {
        const auto stream = aes_block<Rounds>(keys, detail::counter_block(nonce, counter + i));
        for (unsigned j = 0; j < 16; ++j)
            out[16 * i + j] = static_cast<Byte>((in ? in[16 * i + j] : 0) ^ stream[j]);
    }
}

// The fast open path keeps a copy of the AES round keys in its wide keys,
// and the engine's prefix of a nonce is its counter block.
static_assert(sizeof(std::array<Block, 15>) <= sizeof(detail::WideKeys));

template <unsigned Rounds> void aes_wide_keys(const Block* keys, detail::WideKey* wide) noexcept {
    std::memcpy(wide, keys, 16 * (Rounds + 1));
}

template <unsigned Rounds, unsigned Width>
void aes_wide_run(const detail::WideKey* wide, const Block& prefix, std::uint32_t counter,
                  Byte* out, const Byte* in) noexcept {
    std::array<Block, 15> keys;
    std::memcpy(keys.data(), wide, 16 * (Rounds + 1));
    detail::Iv96 nonce;
    std::copy_n(prefix.begin(), nonce.size(), nonce.begin());
    aes_batch<Rounds, Width>(keys.data(), nonce, Block{}, counter, out, in);
}

Block nonce_prefix(const Block*, const detail::Iv96& nonce) noexcept {
    return detail::counter_block(nonce, 0);
}

template <unsigned Rounds, unsigned Width, unsigned Tail>
constexpr detail::WideBatch wide{
    .width = Width,
    .batch_tail_blocks = Tail,
    .wide_keys = aes_wide_keys<Rounds>,
    .run = aes_wide_run<Rounds, Width>
};

Block fake_prefix(const Block*, const detail::Iv96&) noexcept { return Block{}; }

// Engine layouts that cover every path of the GCM code.
enum class Layout {
    block_only,
    one_batch,
    three_batches,
    costed,
    fast_open_wide,
    fast_open_narrow
};
constexpr Layout layouts[] = {Layout::block_only, Layout::one_batch,      Layout::three_batches,
                              Layout::costed,     Layout::fast_open_wide, Layout::fast_open_narrow};

const char* name(Layout layout) {
    switch (layout) {
    case Layout::block_only:
        return "block only";
    case Layout::one_batch:
        return "one batch";
    case Layout::three_batches:
        return "three batches";
    case Layout::costed:
        return "mixed widths";
    case Layout::fast_open_wide:
        return "fast open, width 4";
    case Layout::fast_open_narrow:
        return "fast open, width 2";
    }
    return "unknown";
}

// Batch costs that make the plans use every batch, partial batches and spare
// lanes for E(J0), except the costed layout, whose plans mix widths.
template <unsigned Rounds, unsigned Width> constexpr detail::CtrBatch batch(unsigned cost) {
    return {.run = aes_batch<Rounds, Width>, .width = Width, .cost = cost};
}

template <unsigned Rounds> constexpr detail::CtrBatches one_batch{{batch<Rounds, 2>(2)}};

template <unsigned Rounds>
constexpr detail::CtrBatches three_batches{
    {batch<Rounds, 1>(1), batch<Rounds, 2>(2), batch<Rounds, 4>(4)}
};

template <unsigned Rounds>
constexpr detail::CtrBatches costed{
    {batch<Rounds, 2>(3), batch<Rounds, 4>(4), batch<Rounds, 8>(7)}
};

template <unsigned Rounds>
constexpr detail::CtrBatches fast_open_batches{{batch<Rounds, 2>(2), batch<Rounds, 4>(4)}};
template <const detail::CtrBatches& Batches>
constexpr auto plan = detail::make_ctr_plan(Batches, 2);

template <unsigned Rounds> detail::CipherEngine engine(Layout layout) {
    detail::CipherEngine engine;
    engine.block = aes_block<Rounds>;
    switch (layout) {
    case Layout::block_only:
        break;
    case Layout::one_batch:
        engine.batches = one_batch<Rounds>;
        engine.plan = &plan<one_batch<Rounds>>;
        break;
    case Layout::three_batches:
        engine.batches = three_batches<Rounds>;
        engine.plan = &plan<three_batches<Rounds>>;
        engine.prefix = fake_prefix;
        break;
    case Layout::costed:
        engine.batches = costed<Rounds>;
        engine.plan = &plan<costed<Rounds>>;
        engine.prefix = fake_prefix;
        break;
    case Layout::fast_open_wide:
        engine.batches = fast_open_batches<Rounds>;
        engine.plan = &plan<fast_open_batches<Rounds>>;
        engine.prefix = nonce_prefix;
        engine.wide = &wide<Rounds, 4, 1>;
        engine.fast_open = true;
        break;
    case Layout::fast_open_narrow:
        engine.prefix = nonce_prefix;
        engine.wide = &wide<Rounds, 2, 0>;
        engine.fast_open = true;
        break;
    }
    return engine;
}

std::optional<detail::gcm::State> aes_state(std::span<const Byte> key, Layout layout, Ghash ghash) {
    aes::Schedule schedule;
    if (!aes::expand(key, schedule))
        return std::nullopt;
    detail::gcm::State state{};
    std::copy_n(schedule.keys.begin(), schedule.rounds + 1, state.cipher.keys.begin());
    state.cipher.engine = schedule.rounds == 10   ? engine<10>(layout)
                          : schedule.rounds == 12 ? engine<12>(layout)
                                                  : engine<14>(layout);
    state.ghash_backend = ghash;
    detail::gcm::setup_ghash(state);
    return state;
}

// Calls f(layout, ghash, label) for every engine layout and available GHASH.
template <class F> void for_each_configuration(F f) {
    for (auto layout : layouts)
        for (auto ghash : backend::ghashes())
            if (backend::available(ghash)) {
                std::array<char, 64> label{};
                std::snprintf(label.data(), label.size(), "%s, %.*s", name(layout),
                              int(backend::name(ghash).size()), backend::name(ghash).data());
                f(layout, ghash, label.data());
            }
}

// The test AES itself, against FIPS 197 Appendix C.
TEST(GcmAes, TestAesMatchesFips197) {
    constexpr const char* expected[] = {
        "69c4e0d86a7b0430d8cdb78070b4c55a", "dda97ca4864cdfe06eaf70a0ec0d7191",
        "8ea2b7ca516745bfeafc49904b496089"
    };
    std::array<Byte, 32> key;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i);
    const auto plaintext = hex_array<16>("00112233445566778899aabbccddeeff");
    for (unsigned i = 0; i < 3; ++i) {
        aes::Schedule schedule;
        ASSERT_TRUE(aes::expand(std::span<const Byte>(key).first(16 + 8 * i), schedule));
        EXPECT_TRUE(
            std::ranges::equal(aes::encrypt(schedule, plaintext), hex_array<16>(expected[i])))
            << "AES-" << 128 + 64 * i;
    }
}

// Seals and opens every vector in every configuration, or checks that
// opening rejects it without writing output.
void expect_vectors(std::span<const AesGcmVector> vectors) {
    constexpr std::size_t max_size = wycheproof_max_message;
    static_assert(max_size >= wycheproof_max_aad);
    for (const auto& vector : vectors) {
        std::array<Byte, 32> key_bytes;
        static std::array<Byte, max_size> plaintext, ciphertext, aad;
        const auto key = hex(vector.key, key_bytes);
        const auto nonce = hex_array<12>(vector.iv);
        const auto pt = hex(vector.plaintext, plaintext);
        const auto ct = hex(vector.ciphertext, ciphertext);
        const auto associated = hex(vector.aad, aad);
        const auto tag = hex_array<16>(vector.tag);
        for_each_configuration([&](Layout layout, Ghash ghash, const char* label) {
            const auto state = aes_state(key, layout, ghash);
            ASSERT_TRUE(state.has_value()) << vector.name;
            static std::array<Byte, max_size> out;
            out.fill(0xa5);
            const auto output = std::span<Byte>(out).first(ct.size());
            if (vector.valid) {
                const auto sealed = detail::gcm::seal(*state, nonce, pt, output, associated);
                ASSERT_TRUE(sealed.has_value()) << vector.name << ", " << label;
                EXPECT_TRUE(std::ranges::equal(output, ct)) << vector.name << ", " << label;
                EXPECT_EQ(*sealed, tag) << vector.name << ", " << label;
                out.fill(0xa5);
                EXPECT_TRUE(detail::gcm::open(*state, nonce, ct, output, tag, associated))
                    << vector.name << ", " << label;
                EXPECT_TRUE(std::ranges::equal(output, pt)) << vector.name << ", " << label;
            } else {
                EXPECT_FALSE(detail::gcm::open(*state, nonce, ct, output, tag, associated))
                    << vector.name << ", " << label;
                EXPECT_TRUE(std::all_of(out.begin(), out.end(), [](Byte x) { return x == 0xa5; }))
                    << vector.name << ", " << label << ": rejection wrote output";
            }
        });
    }
}

TEST(GcmAes, MatchesNistVectors) { expect_vectors(aes_gcm_vectors); }

TEST(GcmAes, MatchesWycheproofVectors) { expect_vectors(wycheproof_aes_gcm_vectors); }

// GMAC is GCM without plaintext, so the vectors with an empty plaintext are
// GMAC vectors.
void expect_gmac_vectors(std::span<const AesGcmVector> vectors) {
    unsigned checked = 0;
    for (const auto& vector : vectors) {
        if (*vector.plaintext || !vector.valid)
            continue;
        std::array<Byte, 32> key_bytes;
        static std::array<Byte, wycheproof_max_aad> aad;
        const auto key = hex(vector.key, key_bytes);
        const auto nonce = hex_array<12>(vector.iv);
        const auto data = hex(vector.aad, aad);
        const auto tag = hex_array<16>(vector.tag);
        for_each_configuration([&](Layout layout, Ghash ghash, const char* label) {
            const auto state = aes_state(key, layout, ghash);
            ASSERT_TRUE(state.has_value()) << vector.name;
            EXPECT_EQ(detail::gcm::gmac(*state, nonce, data), tag)
                << vector.name << ", " << label << ": GMAC tag";
        });
        ++checked;
    }
    EXPECT_GT(checked, 0u) << "no vectors without plaintext";
}

TEST(GcmAes, GmacMatchesNistVectorsWithoutPlaintext) { expect_gmac_vectors(aes_gcm_vectors); }

TEST(GcmAes, GmacMatchesWycheproofVectorsWithoutPlaintext) {
    expect_gmac_vectors(wycheproof_aes_gcm_vectors);
}

// Longer records cross many batches of each width. Every layout must agree
// with the block-only engine, which the vectors above check directly.
TEST(GcmAes, BatchedEnginesMatchBlockEngineOnLongRecords) {
    std::array<Byte, 32> key{};
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(3 * i + 1);
    static std::array<Byte, 700> input, expected, output;
    static std::array<Byte, 40> aad;
    for (unsigned i = 0; i < input.size(); ++i)
        input[i] = static_cast<Byte>(i * 29 + (i >> 4));
    for (unsigned i = 0; i < aad.size(); ++i)
        aad[i] = static_cast<Byte>(i * 7);
    const auto reference = aes_state(key, Layout::block_only, Ghash::portable);
    ASSERT_TRUE(reference.has_value());
    for (unsigned size = 0; size <= input.size(); size += 13) {
        const detail::Iv96 nonce{
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, static_cast<Byte>(size >> 8), static_cast<Byte>(size)
        };
        const auto message = std::span<const Byte>(input).first(size);
        const auto associated = std::span<const Byte>(aad).first(size % aad.size());
        const auto want = std::span<Byte>(expected).first(size);
        const auto expected_tag = detail::gcm::seal(*reference, nonce, message, want, associated);
        ASSERT_TRUE(expected_tag.has_value());
        for_each_configuration([&](Layout layout, Ghash ghash, const char* label) {
            const auto state = aes_state(key, layout, ghash);
            ASSERT_TRUE(state.has_value());
            const auto got = std::span<Byte>(output).first(size);
            EXPECT_EQ(detail::gcm::seal(*state, nonce, message, got, associated), expected_tag)
                << label << ", size " << size;
            EXPECT_TRUE(std::ranges::equal(got, want)) << label << ", size " << size;
            EXPECT_TRUE(detail::gcm::open(*state, nonce, want, got, *expected_tag, associated))
                << label << ", size " << size;
            EXPECT_TRUE(std::ranges::equal(got, message)) << label << ", size " << size;
        });
    }
}

} // namespace
} // namespace mkv::test
