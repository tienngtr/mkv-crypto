// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Declarations of one set of NEON kernels, included by kernels.hpp into the
// namespace of each instruction set.

// The NEON S-box omits the constant 0x01 output offset, so these take round
// keys adjusted by fold_sbox_constant, except neon_double_round for the key schedule.
void neon_double_round(const Block*, Block*) noexcept;
Block neon_block(const Block*, Block) noexcept;
// The inverse cipher on one block, with the same schedule.
Block neon_inverse_block(const Block*, Block) noexcept;
Block neon_prepare_prefix(const Block*, const Iv96&) noexcept;
// neon_prepare_prefix for count nonces, three at a time.
void neon_prepare_prefixes(const Block*, const Iv96*, Block*, std::size_t) noexcept;
// 2, 3, 4 or 6 blocks in the single-block layout, for short runs; they
// ignore the prefix.
void neon_ctr2(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void neon_ctr3(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void neon_ctr4(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void neon_ctr6(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*, const Byte*) noexcept;
void neon_prefix_ctr16(const Block*, const Iv96&, const Block&, std::uint32_t, Byte*,
                       const Byte*) noexcept;
// Round keys with each byte replicated to 32 bits (19 * 16 words), and the
// cached CTR kernel that takes them.
void neon_wide_keys(const Block*, std::uint32_t*) noexcept;
void neon_wide_ctr16(const std::uint32_t*, const Block&, std::uint32_t, Byte*,
                     const Byte*) noexcept;
// Keystream blocks with a nonce per lane: block i uses the cached prefix
// prefixes[i] and the counter counters[i].
void neon_lanes_ctr16(const std::uint32_t*, const Block*, const Byte*, Byte*) noexcept;
// Independent blocks (BlocksFunction) in batches of 16.
void neon_blocks16(const Block*, const Byte*, Byte*, std::size_t, const UnitTweaks*) noexcept;
// The inverse batch, over the same schedule.
void neon_inverse_blocks16(const Block*, const Block*, const Byte*, Byte*, std::size_t,
                           const UnitTweaks*) noexcept;
bool neon_sbox_selftest() noexcept;

// The kernels above, for code that takes one instruction set's kernels as a
// template argument.
struct Kernels {
    static constexpr auto double_round = neon_double_round;
    static constexpr auto block = neon_block;
    static constexpr auto prepare_prefix = neon_prepare_prefix;
    static constexpr auto prepare_prefixes = neon_prepare_prefixes;
    static constexpr auto ctr2 = neon_ctr2;
    static constexpr auto ctr3 = neon_ctr3;
    static constexpr auto ctr4 = neon_ctr4;
    static constexpr auto ctr6 = neon_ctr6;
    static constexpr auto prefix_ctr16 = neon_prefix_ctr16;
    static constexpr auto wide_keys = neon_wide_keys;
    static constexpr auto wide_ctr16 = neon_wide_ctr16;
    static constexpr auto lanes_ctr16 = neon_lanes_ctr16;
    static constexpr auto blocks16 = neon_blocks16;
    static constexpr auto inverse_blocks16 = neon_inverse_blocks16;
    static constexpr auto sbox_selftest = neon_sbox_selftest;
};
