// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_AES_ENGINES_HPP_D1bg0I
#define INCLUDED_AES_ENGINES_HPP_D1bg0I
// Cipher engines built from the portable test AES, for running the mode code
// against AES vectors. They declare small CTR batch widths and a fast open
// path, so the batching, tail, spare-lane and fast open logic all run on
// short vectors.

#include "aes.hpp"
#include "engine/engine.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <optional>
#include <span>

namespace mkv::test {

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

inline Block nonce_prefix(const Block*, const detail::Iv96& nonce) noexcept {
    return detail::counter_block(nonce, 0);
}

template <unsigned Rounds, unsigned Width, unsigned Tail>
constexpr detail::WideBatch wide{
    .width = Width,
    .batch_tail_blocks = Tail,
    .wide_keys = aes_wide_keys<Rounds>,
    .run = aes_wide_run<Rounds, Width>
};

inline Block fake_prefix(const Block*, const detail::Iv96&) noexcept { return Block{}; }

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

inline const char* name(Layout layout) {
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

// The AES key schedule of key in a cipher state with the engine of layout,
// or nothing for a key size AES does not have.
inline std::optional<detail::CipherState> aes_cipher(std::span<const Byte> key, Layout layout) {
    aes::Schedule schedule;
    if (!aes::expand(key, schedule))
        return std::nullopt;
    detail::CipherState cipher{};
    std::copy_n(schedule.keys.begin(), schedule.rounds + 1, cipher.keys.begin());
    cipher.engine = schedule.rounds == 10   ? engine<10>(layout)
                    : schedule.rounds == 12 ? engine<12>(layout)
                                            : engine<14>(layout);
    return cipher;
}

template <unsigned Rounds>
void aes_inverse_blocks(const Block*, const Block* keys, const Byte* in, Byte* out,
                        std::size_t count, const detail::UnitTweaks* tweaks) noexcept {
    aes::Schedule schedule;
    schedule.rounds = Rounds;
    std::copy_n(keys, Rounds + 1, schedule.keys.begin());
    for (std::size_t i = 0; i < count; ++i) {
        Block block;
        std::copy_n(in + 16 * i, 16, block.begin());
        if (tweaks)
            block = detail::xor_block(block, detail::unit_tweak(*tweaks, i));
        block = aes::decrypt(schedule, block);
        if (tweaks) {
            auto& tweak = detail::unit_tweak(*tweaks, i);
            block = detail::xor_block(block, tweak);
            detail::double_tweak(tweak);
        }
        std::copy_n(block.begin(), 16, out + 16 * i);
    }
}

// AES for the modes of independent blocks, encrypting block by block, or
// nothing for a key size AES does not have.
inline std::optional<detail::BlockCipherState> aes_block_cipher(std::span<const Byte> key) {
    const auto cipher = aes_cipher(key, Layout::block_only);
    if (!cipher)
        return std::nullopt;
    detail::BlockCipherState state{};
    state.cipher = *cipher;
    state.inverse.keys = cipher->keys;
    const auto rounds = key.size() / 4 + 6;
    state.inverse.blocks = rounds == 10   ? aes_inverse_blocks<10>
                           : rounds == 12 ? aes_inverse_blocks<12>
                                          : aes_inverse_blocks<14>;
    return state;
}

} // namespace mkv::test

#endif // INCLUDED_AES_ENGINES_HPP_D1bg0I
