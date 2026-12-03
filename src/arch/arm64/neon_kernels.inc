// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The NEON kernels, included once per instruction set: by neon.cpp for
// baseline Armv8-A into namespace armv8, and by neon_sha3.cpp, compiled with
// FEAT_SHA3, into namespace sha3. With SHA3, three-way XORs use EOR3. It
// defines the kernels in the namespace MKV_NEON_ISA names, so it has no
// include guard and no other file includes it.
#include "arch/arm64/kernels.hpp"
#include "arch/block_planes.hpp"
#include "arch/inverse_sbox.hpp"
#include "arch/prefix_planes.hpp"
#include "common/compiler.hpp"
#include "mkv128/sbox_tables.hpp"

#include <arm_neon.h>

#if !defined(MKV_NEON_ISA)
#error "define MKV_NEON_ISA to the namespace of the kernels"
#endif

namespace mkv::detail::MKV_NEON_ISA {
namespace {

using Vector = uint8x16_t;

MKV_INLINE Vector load(const Block& block) { return vld1q_u8(block.data()); }

// The log tables with markers for zero (see sbox), the exp tables over two
// periods (indices 0..31), and the S-box outputs for the zero cases indexed
// by h + 0x2b: inverse(a) at 13 log a when b is zero, and inverse(b) << 4 at
// 16 + log b when a is zero.
struct NeonTables {
    Block log1{}, log13{};
    Byte exp1[32]{}, exp11[32]{}, zero[32]{};

    constexpr NeonTables() {
        log1 = sbox_tables.log1;
        log1[0] = 0xd5;
        log13 = sbox_tables.log13;
        log13[0] = 0xe5;
        for (unsigned i = 0; i < 32; ++i) {
            exp1[i] = sbox_tables.exp1[i % 15];
            exp11[i] = sbox_tables.exp11[i % 15];
        }
        for (unsigned i = 0; i < 15; ++i) {
            // 7 = 1 / 13 mod 15.
            zero[i] = sbox_tables.inverse[sbox_tables.exp1[(7 * i) % 15]];
            zero[16 + i] = static_cast<Byte>(sbox_tables.inverse[sbox_tables.exp1[i]] << 4);
        }
    }
};

alignas(16) constexpr NeonTables neon_tables{};

// The S-box tables and constants. The empty asm hides the constants from the
// compiler so that it keeps them in registers instead of re-materializing
// them with MOVI, which would take a vector pipe before every use. The
// tables stay visible: with 16 state planes there are too few registers to
// hold them all, and reloading a table from read-only memory uses a load
// pipe instead of spilling it to the stack.
struct SboxRegisters {
    Vector log1, log11, log13, mask, reduction;
    uint8x16x2_t exp1, exp11, zero;

    MKV_INLINE SboxRegisters()
        : log1(load(neon_tables.log1)), log11(load(sbox_tables.log11)),
          log13(load(neon_tables.log13)), mask(vdupq_n_u8(15)), reduction(vdupq_n_u8(0x2b)),
          exp1(vld1q_u8_x2(neon_tables.exp1)), exp11(vld1q_u8_x2(neon_tables.exp11)),
          zero(vld1q_u8_x2(neon_tables.zero)) {
        asm("" : "+w"(mask), "+w"(reduction));
    }
};

// The S-box without its 0x01 output offset in 12 instructions, with
// h = 13 log a + log b and l = 11 log a + log b (26 = 11 mod 15). Both are
// at most 28 and index exp tables that span two periods, so they need no
// reduction mod 15. TBL returns zero for any index past the table, and TBX
// keeps the destination byte there, which gives two shortcuts:
// - SLI joins the two nibbles of the product, so no pre-shifted tables;
// - log 0 is 0xd5 in the log b table, 0xe5 in the log 13 table and 0xc0 in
//   the log 11 table, so l and h are at least 0x80 in the zero cases, and
//   h + 0x2b is 13 log a (b zero), 16 + log b (a zero) or 0xe5 (both, a
//   wrapped sum). One TBX then replaces the zero product with the S-box
//   output from a 32-byte table. Otherwise h + 0x2b is from 0x2b to 0x47, so
//   TBX keeps the product. 0x2b is also the LFSR reduction constant, so the
//   S-box needs no register of its own for it.
MKV_INLINE Vector sbox(Vector x, const SboxRegisters& t) {
    const auto b_log = vqtbl1q_u8(t.log1, vandq_u8(x, t.mask));
    const auto a = vshrq_n_u8(x, 4);
    const auto high_log = vaddq_u8(vqtbl1q_u8(t.log13, a), b_log);
    const auto low_log = vaddq_u8(vqtbl1q_u8(t.log11, a), b_log);
    const auto product = vsliq_n_u8(vqtbl2q_u8(t.exp1, low_log), vqtbl2q_u8(t.exp11, high_log), 4);
    return vqtbx2q_u8(product, t.zero, vaddq_u8(high_log, t.reduction));
}

// Multiplication by x in the LFSR field, and s ^ xtime(f).
MKV_INLINE Vector xtime(Vector f, const SboxRegisters& t) {
    return vaddq_u8(f, f) ^ (vcltzq_s8(vreinterpretq_s8_u8(f)) & t.reduction);
}

MKV_INLINE Vector xor3(Vector a, Vector b, Vector c) {
#if defined(__ARM_FEATURE_SHA3)
    return veor3q_u8(a, b, c);
#else
    return a ^ b ^ c;
#endif
}

MKV_INLINE Vector xtime_xor(Vector f, Vector s, const SboxRegisters& t) {
    return xor3(s, vaddq_u8(f, f), vcltzq_s8(vreinterpretq_s8_u8(f)) & t.reduction);
}

// The Ops of prefix_ctr: 16 blocks in byte planes.
struct Neon {
    using Vector = uint8x16_t;
    static constexpr unsigned width = 16;
    static constexpr bool xtime_offset = false;
    // Words per round_on_words group. One word at a time measured fastest with
    // EOR3: 3.5% fewer cycles than two on a Cortex-X4 and Cortex-A720.
    // Without it, two words: the same as one on a Cortex-A76 and 3% faster
    // than one on a Cortex-A55; four were 2% slower on both.
#if defined(__ARM_FEATURE_SHA3)
    static constexpr unsigned group = 1;
#else
    static constexpr unsigned group = 2;
#endif
    SboxRegisters box;

    static Vector byte(int b) { return vdupq_n_u8(static_cast<std::uint8_t>(b)); }

    static Vector key(const WideKey* p) { return vreinterpretq_u8_u32(vld1q_dup_u32(p)); }

    static void spread_key(const Block& key, const Block& offset, WideKey* out) {
        const auto bytes = load(key) ^ load(offset);
        alignas(16) constexpr Byte index[16] = {0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3};
        const auto first = vld1q_u8(index);
        for (unsigned q = 0; q < 4; ++q)
            vst1q_u32(out + 4 * q,
                      vreinterpretq_u32_u8(vqtbl1q_u8(
                          bytes, vaddq_u8(first, vdupq_n_u8(static_cast<Byte>(4 * q))))));
    }

    static Vector add(Vector a, Vector b) { return vaddq_u8(a, b); }

    static Vector load_lanes(const Byte* data) { return vld1q_u8(data); }

    // high + 1 in lanes where byte0 wrapped around below low, high elsewhere.
    static Vector carry_plane(Vector byte0, Vector low, unsigned high) {
        return vsubq_u8(byte(static_cast<int>(high)), vcltq_u8(byte0, low));
    }

    template <unsigned Group, bool High> static Vector unpack(Vector a, Vector b) {
        if constexpr (Group == 1) {
            return High ? vzip2q_u8(a, b) : vzip1q_u8(a, b);
        } else if constexpr (Group == 2) {
            const auto x = vreinterpretq_u16_u8(a), y = vreinterpretq_u16_u8(b);
            return vreinterpretq_u8_u16(High ? vzip2q_u16(x, y) : vzip1q_u16(x, y));
        } else if constexpr (Group == 4) {
            const auto x = vreinterpretq_u32_u8(a), y = vreinterpretq_u32_u8(b);
            return vreinterpretq_u8_u32(High ? vzip2q_u32(x, y) : vzip1q_u32(x, y));
        } else {
            const auto x = vreinterpretq_u64_u8(a), y = vreinterpretq_u64_u8(b);
            return vreinterpretq_u8_u64(High ? vzip2q_u64(x, y) : vzip1q_u64(x, y));
        }
    }

    static Vector load_row(const Byte* in) { return vld1q_u8(in); }

    static void store_row(Byte* out, Vector x) { vst1q_u8(out, x); }

    static void xor_row(Byte* out, const Byte* in, Vector x) { vst1q_u8(out, vld1q_u8(in) ^ x); }

    MKV_INLINE Vector substitute(Vector x) const { return sbox(x, box); }

    MKV_INLINE Vector xtime(Vector f) const { return MKV_NEON_ISA::xtime(f, box); }
#if defined(__ARM_FEATURE_SHA3)
    // With EOR3, prefix_rounds also folds the round keys into XWords.
    static Vector xor3(Vector a, Vector b, Vector c) { return veor3q_u8(a, b, c); }

    MKV_INLINE Vector xtime_xor(Vector f, Vector s) const {
        return MKV_NEON_ISA::xtime_xor(f, s, box);
    }
#endif
};

// The inverse S-box tables, laid out like NeonTables: logs with markers
// for zero, exp7 over two periods, and the outputs of the zero cases.
struct NeonInverseTables {
    Block log1{}, log2{}, log4{};
    Byte exp7[32]{}, zero[32]{};

    constexpr NeonInverseTables() {
        log1 = inverse_sbox_tables.log1;
        log1[0] = 0xe5;
        log2 = inverse_sbox_tables.log2;
        log4 = inverse_sbox_tables.log4;
        log4[0] = 0xd5;
        for (unsigned i = 0; i < 32; ++i)
            exp7[i] = inverse_sbox_tables.exp7[i % 15];
        for (unsigned i = 0; i < 15; ++i) {
            zero[i] = static_cast<Byte>(sbox_tables.inverse[sbox_tables.exp1[i]] << 4);
            // 4 = 1 / 4 mod 15.
            zero[16 + i] = sbox_tables.inverse[sbox_tables.exp1[(4 * i) % 15]];
        }
    }
};

alignas(16) constexpr NeonInverseTables neon_inverse_tables{};

// The inverse S-box without the 0x01 offset in 13 instructions, with the
// tricks of sbox: for output nibbles H and L, h = log L + 4 log H and
// l = 2 log L + log H index exp7 over two periods, and their joined
// product is the input. log 0 is 0xe5 in the log 1 table, 0xd5 in the
// log 4 table and 0xc0 in the log 2 table, so h and l are at least 0x80 in
// the zero cases, and h + 0x2b is log L (H zero), 16 + 4 log H (L zero) or
// past the table (both). One TBX then replaces the zero product with the
// input from a 32-byte table: L^14 << 4 or H^14.
struct NeonInverseSboxRegisters {
    Vector log1, log2, log4;
    uint8x16x2_t exp7, zero;

    MKV_INLINE NeonInverseSboxRegisters()
        : log1(load(neon_inverse_tables.log1)), log2(load(neon_inverse_tables.log2)),
          log4(load(neon_inverse_tables.log4)), exp7(vld1q_u8_x2(neon_inverse_tables.exp7)),
          zero(vld1q_u8_x2(neon_inverse_tables.zero)) {}
};

MKV_INLINE Vector inverse_sbox(Vector y, const NeonInverseSboxRegisters& t,
                               const SboxRegisters& box) {
    const auto low = vandq_u8(y, box.mask);
    const auto high = vshrq_n_u8(y, 4);
    const auto h = vaddq_u8(vqtbl1q_u8(t.log1, low), vqtbl1q_u8(t.log4, high));
    const auto l = vaddq_u8(vqtbl1q_u8(t.log2, low), vqtbl1q_u8(t.log1, high));
    const auto product = vsliq_n_u8(vqtbl2q_u8(t.exp7, l), vqtbl2q_u8(t.exp7, h), 4);
    return vqtbx2q_u8(product, t.zero, vaddq_u8(h, box.reduction));
}

// The Ops of the inverse batch, with the LFSR step of the forward one. The
// inverse rounds keep all four words per group: with EOR3, groups of
// one or two words cost 2-7% more on a Cortex-X925 and Cortex-A720.
struct NeonInverse : Neon {
    NeonInverseSboxRegisters inverse;

    MKV_INLINE Vector inverse_substitute(Vector y) const {
        return MKV_NEON_ISA::inverse_sbox(y, inverse, box);
    }
};

// One block: the four words of a round side by side in one register.
template <bool Canonical> MKV_INLINE Vector substitute(Vector x, const SboxRegisters& t) {
    const auto y = sbox(x, t);
    if constexpr (Canonical)
        return y ^ vdupq_n_u8(1);
    return y;
}

alignas(16) constexpr Byte rotation[16] = {0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14};
alignas(16) constexpr Byte inverse_rotation[16] = {0,  1,  2, 3, 7,  4,  5,  6,
                                                   10, 11, 8, 9, 13, 14, 15, 12};
alignas(16) constexpr Byte first_byte[16] = {0, 0, 0, 0, 4, 4, 4, 4, 8, 8, 8, 8, 12, 12, 12, 12};
alignas(16) constexpr std::uint32_t byte_masks[3][4] = {
    {0xff, 0xff, 0xff, 0xff},
    {0xff00, 0xff00, 0xff00, 0xff00},
    {0xff0000, 0xff0000, 0xff0000, 0xff0000}
};

// A round up to XWords in the single-block layout, as in ssse3.cpp: the
// rotation and the byte broadcasts are TBL lookups.
template <bool Canonical = false>
MKV_INLINE Vector round_before_xwords(Vector x, Vector first, Vector second,
                                      const SboxRegisters& t) {
    x = vqtbl1q_u8(substitute<Canonical>(x ^ first, t), vld1q_u8(rotation));
    const auto index = vld1q_u8(first_byte);
    const auto one = vdupq_n_u8(1);
    auto a = vqtbl1q_u8(x, index);
    auto b = vqtbl1q_u8(x, vaddq_u8(index, one));
    auto c = vqtbl1q_u8(x, vaddq_u8(index, vaddq_u8(one, one)));
    auto d = vqtbl1q_u8(x, vaddq_u8(index, vdupq_n_u8(3)));
    for (unsigned step = 0; step < 4; ++step) {
        const auto next = xtime_xor(b ^ d, xor3(a, c, d), t);
        a = b;
        b = c;
        c = d;
        d = next;
    }
    // Pick one byte of each replicated word component.
    const auto mask = [](unsigned i) { return vreinterpretq_u8_u32(vld1q_u32(byte_masks[i])); };
    x = vbslq_u8(mask(0), a, vbslq_u8(mask(1), b, vbslq_u8(mask(2), c, d)));
    return substitute<Canonical>(x ^ second, t);
}

template <bool Canonical = false>
MKV_INLINE Vector round_function(Vector x, Vector first, Vector second, const SboxRegisters& t) {
    // XWords: with e = x rotated by two words, each word becomes the XOR
    // of the other three, which is e ^ swap(x ^ e) for swap exchanging the
    // words in each half.
    x = round_before_xwords<Canonical>(x, first, second, t);
    const auto e = vextq_u8(x, x, 8);
    return e ^ vreinterpretq_u8_u32(vrev64q_u32(vreinterpretq_u32_u8(x ^ e)));
}

// The inverse of round_function with the same keys: XWords, which undoes itself,
// then round_before_xwords backwards.
MKV_INLINE Vector inverse_round_function(Vector x, Vector first, Vector second,
                                         const SboxRegisters& t,
                                         const NeonInverseSboxRegisters& inverse) {
    const auto e = vextq_u8(x, x, 8);
    x = e ^ vreinterpretq_u8_u32(vrev64q_u32(vreinterpretq_u32_u8(x ^ e)));
    x = inverse_sbox(x, inverse, t) ^ second;
    const auto index = vld1q_u8(first_byte);
    const auto one = vdupq_n_u8(1);
    auto a = vqtbl1q_u8(x, index);
    auto b = vqtbl1q_u8(x, vaddq_u8(index, one));
    auto c = vqtbl1q_u8(x, vaddq_u8(index, vaddq_u8(one, one)));
    auto d = vqtbl1q_u8(x, vaddq_u8(index, vdupq_n_u8(3)));
    for (unsigned step = 0; step < 4; ++step) {
        const auto dropped = xtime_xor(a ^ c, xor3(d, b, c), t);
        d = c;
        c = b;
        b = a;
        a = dropped;
    }
    const auto mask = [](unsigned i) { return vreinterpretq_u8_u32(vld1q_u32(byte_masks[i])); };
    x = vbslq_u8(mask(0), a, vbslq_u8(mask(1), b, vbslq_u8(mask(2), c, d)));
    x = vqtbl1q_u8(x, vld1q_u8(inverse_rotation));
    return inverse_sbox(x, inverse, t) ^ first;
}

Block save(Vector x) {
    Block result;
    vst1q_u8(result.data(), x);
    return result;
}

} // namespace

namespace {

// Up to Registers counter blocks in the single-block layout, one per
// register. The registers are independent, so their latency-bound round
// chains overlap, unlike the single-block function.
template <unsigned Registers>
void small_ctr(const Block* keys, const Iv96& nonce, std::uint32_t counter, Byte* out,
               const Byte* in) noexcept {
    const SboxRegisters t;
    Vector x[Registers];
    for (unsigned j = 0; j < Registers; ++j)
        x[j] = load(counter_block(nonce, counter + j));
    for (unsigned r = 0; r < 18; r += 2) {
        const auto first = load(keys[r]), second = load(keys[r + 1]);
        MKV_UNROLL
        for (unsigned j = 0; j < Registers; ++j)
            x[j] = round_function(x[j], first, second, t);
    }
    const auto last = load(keys[18]);
    for (unsigned j = 0; j < Registers; ++j) {
        auto stream = x[j] ^ last;
        if (in)
            stream ^= vld1q_u8(in + 16 * j);
        vst1q_u8(out + 16 * j, stream);
    }
}

} // namespace

void neon_ctr2(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter, Byte* out,
               const Byte* in) noexcept {
    small_ctr<2>(keys, nonce, counter, out, in);
}

void neon_ctr3(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter, Byte* out,
               const Byte* in) noexcept {
    small_ctr<3>(keys, nonce, counter, out, in);
}

void neon_ctr4(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter, Byte* out,
               const Byte* in) noexcept {
    small_ctr<4>(keys, nonce, counter, out, in);
}

void neon_ctr6(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter, Byte* out,
               const Byte* in) noexcept {
    small_ctr<6>(keys, nonce, counter, out, in);
}

namespace {

// neon_prepare_prefix on one nonce per register: the first round of
// words 0..2, and the second of word 3 after XWords.
MKV_INLINE Vector prefix1(Vector counter0, Vector k0, Vector k1, Vector k2, Vector k3,
                          const SboxRegisters& t) {
    const auto zero = vdupq_n_u8(0);
    const auto cached = round_before_xwords(counter0, k0, k1, t);
    const auto sum = cached ^ vextq_u8(cached, zero, 4) ^ vextq_u8(cached, zero, 8);
    const auto next = round_before_xwords(vextq_u8(zero, sum, 4), k2, k3, t);
    return vreinterpretq_u8_u32(
        vcopyq_laneq_u32(vreinterpretq_u32_u8(cached), 3, vreinterpretq_u32_u8(next), 3));
}

} // namespace

// Runs of at least this many nonces take a batch of 16 in byte planes,
// padded if needed; shorter ones go three at a time. A batch costs about the
// same for any count: 560 cycles on a Cortex-A76 against 665 for four
// nonces three at a time, and 254 to 437 with EOR3 on the Cortex-X925, X4
// and A720 against 287 to 500.
constexpr std::size_t prefixes_min_planes = 4;

void neon_prepare_prefixes(const Block* keys, const Iv96* nonces, Block* prefixes,
                           std::size_t count) noexcept {
    const auto done = prefixes_in_batches<Neon, prefixes_min_planes>(keys, nonces, prefixes, count);
    nonces += done;
    prefixes += done;
    count -= done;
    const SboxRegisters t;
    const auto k0 = load(keys[0]), k1 = load(keys[1]), k2 = load(keys[2]), k3 = load(keys[3]);
    // Three nonces at a time; the last group repeats its last nonce.
    for (std::size_t base = 0; base < count; base += 3) {
        Vector x[3];
        for (unsigned j = 0; j < 3; ++j)
            x[j] = load(counter_block(nonces[std::min(base + j, count - 1)], 0));
        MKV_UNROLL
        for (unsigned j = 0; j < 3; ++j)
            x[j] = prefix1(x[j], k0, k1, k2, k3, t);
        for (unsigned j = 0; j < 3 && base + j < count; ++j)
            prefixes[base + j] = save(x[j]);
    }
}

Block neon_prepare_prefix(const Block* keys, const Iv96& nonce) noexcept {
    const SboxRegisters t;
    auto cached =
        save(round_before_xwords(load(counter_block(nonce, 0)), load(keys[0]), load(keys[1]), t));
    Block next{};
    for (unsigned i = 0; i < 4; ++i)
        next[12 + i] = cached[i] ^ cached[4 + i] ^ cached[8 + i];
    next = save(round_before_xwords(load(next), load(keys[2]), load(keys[3]), t));
    for (unsigned i = 12; i < 16; ++i)
        cached[i] = next[i];
    return cached;
}

void neon_double_round(const Block* first, Block* states) noexcept {
    // Two independent latency-bound chains, which the CPU overlaps.
    const SboxRegisters t;
    const auto zero = vdupq_n_u8(0);
    auto a = round_function<true>(load(states[0]), load(first[0]), zero, t);
    auto b = round_function<true>(load(states[1]), load(first[1]), zero, t);
    states[0] = save(round_function<true>(a, zero, zero, t));
    states[1] = save(round_function<true>(b, zero, zero, t));
}

Block neon_block(const Block* schedule, Block state) noexcept {
    const SboxRegisters t;
    auto x = load(state);
    for (unsigned round = 0; round < 18; round += 2)
        x = round_function(x, load(schedule[round]), load(schedule[round + 1]), t);
    return save(x ^ load(schedule[18]));
}

Block neon_inverse_block(const Block* schedule, Block state) noexcept {
    const SboxRegisters t;
    const NeonInverseSboxRegisters inverse;
    auto x = load(state) ^ load(schedule[18]);
    for (unsigned round = 18; round > 0; round -= 2)
        x = inverse_round_function(x, load(schedule[round - 2]), load(schedule[round - 1]), t,
                                   inverse);
    return save(x);
}

void neon_prefix_ctr16(const Block* keys, const Iv96&, const Block& prefix, std::uint32_t counter,
                       Byte* out, const Byte* in) noexcept {
    prefix_ctr_from_keys<Neon>(keys, prefix, counter, out, in);
}

void neon_wide_keys(const Block* keys, std::uint32_t* wide) noexcept {
    make_wide_keys<Neon>(keys, wide);
}

void neon_lanes_ctr16(const std::uint32_t* wide, const Block* prefixes, const Byte* counters,
                      Byte* out) noexcept {
    lanes_ctr(Neon(), wide, prefixes, counters, out);
}

void neon_wide_ctr16(const std::uint32_t* wide, const Block& prefix, std::uint32_t counter,
                     Byte* out, const Byte* in) noexcept {
    prefix_ctr(Neon(), wide, prefix, counter, out, in);
}

// Final runs of at least this many blocks take a padded batch of 16, for
// encryption and decryption. A padded batch with its key replication took
// 3,390 cycles on a Cortex-A76 against 810 per single block, and with EOR3
// 2,900 to 3,300 on the Cortex-X925, X4 and A720 against about 700, so
// four single blocks cost less on all of them.
constexpr unsigned neon_min_tail = 5;

void neon_blocks16(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                   const UnitTweaks* tweak) noexcept {
    blocks_in_planes<Neon, neon_min_tail, neon_block>(keys, in, out, count, tweak);
}

// Final runs pad as for encryption: on a Cortex-A76, a padded inverse batch
// took 3,540 cycles against 780 per single block, and with EOR3 3,200 to
// 3,330 on the Cortex-X925, X4 and A720 against about 700.
void neon_inverse_blocks16(const Block* keys, const Block*, const Byte* in, Byte* out,
                           std::size_t count, const UnitTweaks* tweak) noexcept {
    inverse_blocks_in_planes<NeonInverse, neon_min_tail, neon_inverse_block>(keys, in, out, count,
                                                                             tweak);
}

// Exhaustive check of the NEON S-box against the reference definition.
bool neon_sbox_selftest() noexcept {
    const SboxRegisters t;
    for (unsigned base = 0; base < 256; base += 16) {
        Block in, out;
        for (unsigned i = 0; i < 16; ++i)
            in[i] = static_cast<Byte>(base + i);
        out = save(sbox(load(in), t));
        for (unsigned i = 0; i < 16; ++i)
            if (out[i] != static_cast<Byte>(detail::sbox(in[i]) ^ 1))
                return false;
    }
    return true;
}

} // namespace mkv::detail::MKV_NEON_ISA
