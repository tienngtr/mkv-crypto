// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The WebAssembly SIMD128 kernels, after the NEON ones: i8x16.swizzle
// returns zero for any index past its 16-byte table, like TBL.
#include "arch/block_planes.hpp"
#include "arch/inverse_sbox.hpp"
#include "arch/prefix_planes.hpp"
#include "arch/wasm/kernels.hpp"
#include "common/compiler.hpp"
#include "mkv128/sbox_tables.hpp"

#include <wasm_simd128.h>

#include <algorithm>

namespace mkv::detail {
namespace {

using Vector = v128_t;

MKV_INLINE Vector load(const Block& block) { return wasm_v128_load(block.data()); }

MKV_INLINE Vector splat(int b) { return wasm_i8x16_splat(static_cast<std::int8_t>(b)); }

// The log tables with markers for zero (see sbox), the exp tables with the
// high one shifted into the high nibble, the S-box outputs for the zero
// cases indexed by h + 0x2b (inverse(a) at 13 log a when b is zero, and
// inverse(b) << 4 at 16 + log b when a is zero), and the constants of the
// S-box and the LFSR step.
struct WasmTables {
    Block log1{}, log11{}, log13{}, exp1{}, exp11{}, zero_low{}, zero_high{};
    Block fifteen{}, reduction{}, sixteen{}, zero{};
    // Byte i of each 32-bit word, for the single-block layout.
    Block word_bytes[3]{};

    constexpr WasmTables() {
        log1 = sbox_tables.log1;
        log1[0] = 0xd5;
        log11 = sbox_tables.log11;
        log13 = sbox_tables.log13;
        log13[0] = 0xe5;
        exp1 = sbox_tables.exp1;
        for (unsigned i = 0; i < 16; ++i) {
            exp11[i] = static_cast<Byte>(sbox_tables.exp11[i] << 4);
            fifteen[i] = 15;
            reduction[i] = 0x2b;
            sixteen[i] = 16;
            if (i % 4 < 3)
                word_bytes[i % 4][i] = 0xff;
        }
        for (unsigned i = 0; i < 15; ++i) {
            // 7 = 1 / 13 mod 15.
            zero_low[i] = sbox_tables.inverse[sbox_tables.exp1[(7 * i) % 15]];
            zero_high[i] = static_cast<Byte>(sbox_tables.inverse[sbox_tables.exp1[i]] << 4);
        }
    }
};

alignas(16) constexpr WasmTables wasm_tables{};

// Hides x from the optimizer.
template <class T> MKV_INLINE T opaque(T x) {
    asm("" : "+r"(x));
    return x;
}

// The S-box tables and constants, loaded through a pointer the compiler
// cannot see through. As v128.const, V8 rematerializes each constant from
// immediates at every use (four or five instructions on x86-64) instead of
// spilling it, which made the 16-block batch twice as slow.
struct SboxRegisters {
    Vector log1, log11, log13, exp1, exp11, zero_low, zero_high;
    Vector fifteen, reduction, sixteen, zero, word_bytes[3];

    MKV_INLINE explicit SboxRegisters(const WasmTables* t = opaque(&wasm_tables))
        : log1(load(t->log1)), log11(load(t->log11)), log13(load(t->log13)), exp1(load(t->exp1)),
          exp11(load(t->exp11)), zero_low(load(t->zero_low)), zero_high(load(t->zero_high)),
          fifteen(load(t->fifteen)), reduction(load(t->reduction)), sixteen(load(t->sixteen)),
          zero(load(t->zero)),
          word_bytes{load(t->word_bytes[0]), load(t->word_bytes[1]), load(t->word_bytes[2])} {}
};

// The S-box without its 0x01 output offset, with h = 13 log a + log b and
// l = 11 log a + log b (26 = 11 mod 15), both at most 28, reduced mod 15 by
// an unsigned minimum with the value less 15. log 0 is 0xd5 in the log b
// table, 0xe5 in the log 13 table and 0xc0 in the log 11 table, so l and h
// are at least 0x95 in the zero cases and stay past the exp tables after
// the reduction, which zeroes the product. h + 0x2b is then 13 log a (b
// zero), 16 + log b (a zero) or 0xe5 (both, a wrapped sum), and indexes the
// S-box output of the zero cases in two 16-byte tables; otherwise it is
// from 0x2b to 0x47, past both tables. The high nibble comes from a 16-bit
// shift, which V8 compiles to one instruction, unlike a byte shift.
// A lookup whose indices are below 16 or at least 0x80.
MKV_INLINE Vector lookup(Vector table, Vector index) {
#if defined(__wasm_relaxed_simd__)
    return wasm_i8x16_relaxed_swizzle(table, index);
#else
    return wasm_i8x16_swizzle(table, index);
#endif
}

MKV_INLINE Vector sbox(Vector x, const SboxRegisters& t) {
    const auto b_log = lookup(t.log1, x & t.fifteen);
    const auto a = wasm_u16x8_shr(x, 4) & t.fifteen;
    const auto h = wasm_i8x16_add(lookup(t.log13, a), b_log);
    const auto l = wasm_i8x16_add(lookup(t.log11, a), b_log);
    const auto product = lookup(t.exp1, wasm_u8x16_min(l, wasm_i8x16_sub(l, t.fifteen))) |
                         lookup(t.exp11, wasm_u8x16_min(h, wasm_i8x16_sub(h, t.fifteen)));
    const auto index = wasm_i8x16_add(h, t.reduction);
    return product | wasm_i8x16_swizzle(t.zero_low, index) |
           wasm_i8x16_swizzle(t.zero_high, wasm_i8x16_sub(index, t.sixteen));
}

// Multiplication by x in the LFSR field. Without opaque, LLVM turns the
// doubling and the sign mask into byte shifts, which V8 expands on x86-64.
MKV_INLINE Vector lfsr_xtime(Vector f, const SboxRegisters& t) {
    return wasm_i8x16_add(f, opaque(f)) ^ (wasm_i8x16_lt(f, t.zero) & t.reduction);
}

// The Ops of prefix_ctr: 16 blocks in byte planes.
struct Simd128 {
    using Vector = v128_t;
    static constexpr unsigned width = 16;
    static constexpr bool xtime_offset = false;
    SboxRegisters box;

    static Vector byte(int b) { return splat(b); }

    static Vector key(const WideKey* p) { return wasm_v128_load32_splat(p); }

    static void spread_key(const Block& key, const Block& offset, WideKey* out) {
        const auto bytes = load(key) ^ load(offset);
        alignas(16) constexpr Byte index[16] = {0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3};
        const auto first = wasm_v128_load(index);
        for (unsigned q = 0; q < 4; ++q)
            wasm_v128_store(out + 4 * q,
                            wasm_i8x16_swizzle(bytes, wasm_i8x16_add(first, splat(int(4 * q)))));
    }

    static Vector add(Vector a, Vector b) { return wasm_i8x16_add(a, b); }

    static Vector load_lanes(const Byte* data) { return wasm_v128_load(data); }

    // high + 1 in lanes where byte0 wrapped around below low, high elsewhere.
    static Vector carry_plane(Vector byte0, Vector low, unsigned high) {
        return wasm_i8x16_sub(byte(static_cast<int>(high)), wasm_u8x16_lt(byte0, low));
    }

    template <unsigned Group, bool High> static Vector unpack(Vector a, Vector b) {
        if constexpr (Group == 1) {
            if constexpr (High)
                return wasm_i8x16_shuffle(a, b, 8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14,
                                          30, 15, 31);
            else
                return wasm_i8x16_shuffle(a, b, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7,
                                          23);
        } else if constexpr (Group == 2) {
            return High ? wasm_i16x8_shuffle(a, b, 4, 12, 5, 13, 6, 14, 7, 15)
                        : wasm_i16x8_shuffle(a, b, 0, 8, 1, 9, 2, 10, 3, 11);
        } else if constexpr (Group == 4) {
            return High ? wasm_i32x4_shuffle(a, b, 2, 6, 3, 7)
                        : wasm_i32x4_shuffle(a, b, 0, 4, 1, 5);
        } else {
            return High ? wasm_i64x2_shuffle(a, b, 1, 3) : wasm_i64x2_shuffle(a, b, 0, 2);
        }
    }

    static Vector load_row(const Byte* in) { return wasm_v128_load(in); }

    static void store_row(Byte* out, Vector x) { wasm_v128_store(out, x); }

    static void xor_row(Byte* out, const Byte* in, Vector x) {
        wasm_v128_store(out, wasm_v128_load(in) ^ x);
    }

    MKV_INLINE Vector substitute(Vector x) const { return sbox(x, box); }

    MKV_INLINE Vector xtime(Vector f) const { return lfsr_xtime(f, box); }
};

// The inverse S-box tables, laid out like WasmTables: logs with markers
// for zero, exp7 also shifted into the high nibble, and the outputs of the
// zero cases.
struct WasmInverseTables {
    Block log1{}, log2{}, log4{}, exp7{}, exp7_high{}, zero_low{}, zero_high{};

    constexpr WasmInverseTables() {
        log1 = inverse_sbox_tables.log1;
        log1[0] = 0xe5;
        log2 = inverse_sbox_tables.log2;
        log4 = inverse_sbox_tables.log4;
        log4[0] = 0xd5;
        exp7 = inverse_sbox_tables.exp7;
        for (unsigned i = 0; i < 16; ++i)
            exp7_high[i] = static_cast<Byte>(exp7[i] << 4);
        for (unsigned i = 0; i < 15; ++i) {
            zero_low[i] = static_cast<Byte>(sbox_tables.inverse[sbox_tables.exp1[i]] << 4);
            // 4 = 1 / 4 mod 15.
            zero_high[i] = sbox_tables.inverse[sbox_tables.exp1[(4 * i) % 15]];
        }
    }
};

alignas(16) constexpr WasmInverseTables wasm_inverse_tables{};

// The inverse S-box tables, loaded through a pointer the compiler cannot
// see through, like SboxRegisters.
struct WasmInverseSboxRegisters {
    Vector log1, log2, log4, exp7, exp7_high, zero_low, zero_high;

    MKV_INLINE explicit WasmInverseSboxRegisters(
        const WasmInverseTables* t = opaque(&wasm_inverse_tables))
        : log1(load(t->log1)), log2(load(t->log2)), log4(load(t->log4)), exp7(load(t->exp7)),
          exp7_high(load(t->exp7_high)), zero_low(load(t->zero_low)),
          zero_high(load(t->zero_high)) {}
};

// The inverse S-box without the 0x01 offset, with the tricks of sbox: for
// output nibbles H and L, h = log L + 4 log H and l = 2 log L + log H,
// reduced mod 15 by an unsigned minimum, index exp7. log 0 is 0xe5 in the
// log 1 table, 0xd5 in the log 4 table and 0xc0 in the log 2 table, so h
// and l stay past the tables in the zero cases, and h + 0x2b is log L (H
// zero), 16 + 4 log H (L zero) or past both zero tables, which hold the
// input of those cases: L^14 << 4 or H^14.
MKV_INLINE Vector wasm_inverse_sbox(Vector y, const WasmInverseSboxRegisters& t,
                                    const SboxRegisters& box) {
    const auto low = y & box.fifteen;
    const auto high = wasm_u16x8_shr(y, 4) & box.fifteen;
    const auto h = wasm_i8x16_add(lookup(t.log1, low), lookup(t.log4, high));
    const auto l = wasm_i8x16_add(lookup(t.log2, low), lookup(t.log1, high));
    const auto product = lookup(t.exp7, wasm_u8x16_min(l, wasm_i8x16_sub(l, box.fifteen))) |
                         lookup(t.exp7_high, wasm_u8x16_min(h, wasm_i8x16_sub(h, box.fifteen)));
    const auto index = wasm_i8x16_add(h, box.reduction);
    return product | wasm_i8x16_swizzle(t.zero_low, index) |
           wasm_i8x16_swizzle(t.zero_high, wasm_i8x16_sub(index, box.sixteen));
}

// The Ops of the inverse batch, with the LFSR step of the forward one.
struct Simd128Inverse : Simd128 {
    WasmInverseSboxRegisters inverse;

    MKV_INLINE Vector inverse_substitute(Vector y) const {
        return wasm_inverse_sbox(y, inverse, box);
    }
};

// One block: the four words of a round side by side in one register.
template <bool Canonical> MKV_INLINE Vector substitute(Vector x, const SboxRegisters& t) {
    const auto y = sbox(x, t);
    if constexpr (Canonical)
        return y ^ splat(1);
    return y;
}

// A round up to XWords in the single-block layout, as in ssse3.cpp: the
// rotation and the byte broadcasts are constant shuffles.
template <bool Canonical = false>
MKV_INLINE Vector round_before_xwords(Vector x, Vector first, Vector second,
                                      const SboxRegisters& t) {
    // The rotation of word i by i bytes, then each byte of the rotated
    // words replicated over its word.
    x = substitute<Canonical>(x ^ first, t);
    x = wasm_i8x16_shuffle(x, x, 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14);
    auto a = wasm_i8x16_shuffle(x, x, 0, 0, 0, 0, 4, 4, 4, 4, 8, 8, 8, 8, 12, 12, 12, 12);
    auto b = wasm_i8x16_shuffle(x, x, 1, 1, 1, 1, 5, 5, 5, 5, 9, 9, 9, 9, 13, 13, 13, 13);
    auto c = wasm_i8x16_shuffle(x, x, 2, 2, 2, 2, 6, 6, 6, 6, 10, 10, 10, 10, 14, 14, 14, 14);
    auto d = wasm_i8x16_shuffle(x, x, 3, 3, 3, 3, 7, 7, 7, 7, 11, 11, 11, 11, 15, 15, 15, 15);
    for (unsigned step = 0; step < 4; ++step) {
        const auto next = a ^ c ^ d ^ lfsr_xtime(b ^ d, t);
        a = b;
        b = c;
        c = d;
        d = next;
    }
    // Pick one byte of each replicated word component.
    x = wasm_v128_bitselect(
        a, wasm_v128_bitselect(b, wasm_v128_bitselect(c, d, t.word_bytes[2]), t.word_bytes[1]),
        t.word_bytes[0]);
    return substitute<Canonical>(x ^ second, t);
}

template <bool Canonical = false>
MKV_INLINE Vector round_function(Vector x, Vector first, Vector second, const SboxRegisters& t) {
    // XWords: with e = x rotated by two words, each word becomes the XOR
    // of the other three, which is e ^ swap(x ^ e) for swap exchanging the
    // words in each half.
    x = round_before_xwords<Canonical>(x, first, second, t);
    const auto e = wasm_i64x2_shuffle(x, x, 1, 0);
    const auto f = x ^ e;
    return e ^ wasm_i32x4_shuffle(f, f, 1, 0, 3, 2);
}

// The inverse of round_function with the same keys: XWords, which undoes itself,
// then round_before_xwords backwards.
MKV_INLINE Vector inverse_round_function(Vector x, Vector first, Vector second,
                                         const SboxRegisters& t,
                                         const WasmInverseSboxRegisters& inverse) {
    const auto e = wasm_i64x2_shuffle(x, x, 1, 0);
    const auto f = x ^ e;
    x = e ^ wasm_i32x4_shuffle(f, f, 1, 0, 3, 2);
    x = wasm_inverse_sbox(x, inverse, t) ^ second;
    auto a = wasm_i8x16_shuffle(x, x, 0, 0, 0, 0, 4, 4, 4, 4, 8, 8, 8, 8, 12, 12, 12, 12);
    auto b = wasm_i8x16_shuffle(x, x, 1, 1, 1, 1, 5, 5, 5, 5, 9, 9, 9, 9, 13, 13, 13, 13);
    auto c = wasm_i8x16_shuffle(x, x, 2, 2, 2, 2, 6, 6, 6, 6, 10, 10, 10, 10, 14, 14, 14, 14);
    auto d = wasm_i8x16_shuffle(x, x, 3, 3, 3, 3, 7, 7, 7, 7, 11, 11, 11, 11, 15, 15, 15, 15);
    for (unsigned step = 0; step < 4; ++step) {
        const auto dropped = d ^ b ^ c ^ lfsr_xtime(a ^ c, t);
        d = c;
        c = b;
        b = a;
        a = dropped;
    }
    x = wasm_v128_bitselect(
        a, wasm_v128_bitselect(b, wasm_v128_bitselect(c, d, t.word_bytes[2]), t.word_bytes[1]),
        t.word_bytes[0]);
    x = wasm_i8x16_shuffle(x, x, 0, 1, 2, 3, 7, 4, 5, 6, 10, 11, 8, 9, 13, 14, 15, 12);
    return wasm_inverse_sbox(x, inverse, t) ^ first;
}

Block save(Vector x) {
    Block result;
    wasm_v128_store(result.data(), x);
    return result;
}

// Up to Registers counter blocks in the single-block layout, one per
// register, so that their latency-bound round chains overlap.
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
            stream ^= wasm_v128_load(in + 16 * j);
        wasm_v128_store(out + 16 * j, stream);
    }
}

// simd128_prepare_prefix on one nonce per register: the first round
// of words 0..2, and the second of word 3 after XWords.
MKV_INLINE Vector prefix1(Vector counter0, Vector k0, Vector k1, Vector k2, Vector k3,
                          const SboxRegisters& t) {
    const auto zero = splat(0);
    const auto cached = round_before_xwords(counter0, k0, k1, t);
    // Words 1 and 2 shifted down to word 0, and their sum moved to word 3.
    const auto sum = cached ^ wasm_i32x4_shuffle(cached, zero, 1, 2, 3, 4) ^
                     wasm_i32x4_shuffle(cached, zero, 2, 3, 4, 4);
    const auto next = round_before_xwords(wasm_i32x4_shuffle(zero, sum, 0, 0, 0, 4), k2, k3, t);
    return wasm_i32x4_shuffle(cached, next, 0, 1, 2, 7);
}

} // namespace

void simd128_ctr2(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter,
                  Byte* out, const Byte* in) noexcept {
    small_ctr<2>(keys, nonce, counter, out, in);
}

void simd128_ctr3(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter,
                  Byte* out, const Byte* in) noexcept {
    small_ctr<3>(keys, nonce, counter, out, in);
}

// Runs of at least this many nonces take a batch of 16 in byte planes,
// padded if needed; shorter ones go three at a time: under V8 on Zen 3+, a
// batch took 193 ns for four nonces against 203 three at a time.
constexpr std::size_t prefixes_min_planes = 4;

void simd128_prepare_prefixes(const Block* keys, const Iv96* nonces, Block* prefixes,
                              std::size_t count) noexcept {
    const auto done =
        prefixes_in_batches<Simd128, prefixes_min_planes>(keys, nonces, prefixes, count);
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

Block simd128_prepare_prefix(const Block* keys, const Iv96& nonce) noexcept {
    const SboxRegisters t;
    return save(prefix1(load(counter_block(nonce, 0)), load(keys[0]), load(keys[1]), load(keys[2]),
                        load(keys[3]), t));
}

void simd128_double_round(const Block* first, Block* states) noexcept {
    const SboxRegisters t;
    const auto zero = splat(0);
    auto a = round_function<true>(load(states[0]), load(first[0]), zero, t);
    auto b = round_function<true>(load(states[1]), load(first[1]), zero, t);
    states[0] = save(round_function<true>(a, zero, zero, t));
    states[1] = save(round_function<true>(b, zero, zero, t));
}

Block simd128_block(const Block* schedule, Block state) noexcept {
    const SboxRegisters t;
    auto x = load(state);
    for (unsigned round = 0; round < 18; round += 2)
        x = round_function(x, load(schedule[round]), load(schedule[round + 1]), t);
    return save(x ^ load(schedule[18]));
}

Block simd128_inverse_block(const Block* schedule, Block state) noexcept {
    const SboxRegisters t;
    const WasmInverseSboxRegisters inverse;
    auto x = load(state) ^ load(schedule[18]);
    for (unsigned round = 18; round > 0; round -= 2)
        x = inverse_round_function(x, load(schedule[round - 2]), load(schedule[round - 1]), t,
                                   inverse);
    return save(x);
}

void simd128_prefix_ctr16(const Block* keys, const Iv96&, const Block& prefix,
                          std::uint32_t counter, Byte* out, const Byte* in) noexcept {
    prefix_ctr_from_keys<Simd128>(keys, prefix, counter, out, in);
}

void simd128_wide_keys(const Block* keys, WideKey* wide) noexcept {
    make_wide_keys<Simd128>(keys, wide);
}

void simd128_lanes_ctr16(const WideKey* wide, const Block* prefixes, const Byte* counters,
                         Byte* out) noexcept {
    lanes_ctr(Simd128(), wide, prefixes, counters, out);
}

// Final runs of seven blocks or more take a padded batch of 16: under V8 on
// Zen 3+, it took 880 ns with its key replication, against 143 per single
// block.
void simd128_blocks16(const Block* keys, const Byte* in, Byte* out, std::size_t count,
                      const UnitTweaks* tweak) noexcept {
    blocks_in_planes<Simd128, 7, simd128_block>(keys, in, out, count, tweak);
}

// Final runs of seven blocks or more take a padded inverse batch: under V8
// on Zen 3+, it took 1,030 ns against 148 per single block.
void simd128_inverse_blocks16(const Block* keys, const Block*, const Byte* in, Byte* out,
                              std::size_t count, const UnitTweaks* tweak) noexcept {
    inverse_blocks_in_planes<Simd128Inverse, 7, simd128_inverse_block>(keys, in, out, count, tweak);
}

void simd128_wide_ctr16(const WideKey* wide, const Block& prefix, std::uint32_t counter, Byte* out,
                        const Byte* in) noexcept {
    prefix_ctr(Simd128(), wide, prefix, counter, out, in);
}

// Exhaustive check of the SIMD128 S-box against the reference definition.
bool simd128_sbox_selftest() noexcept {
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

} // namespace mkv::detail
