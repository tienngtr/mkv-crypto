// SPDX-License-Identifier: MIT
#include "arch/arm64/kernels.hpp"
#include "arch/prefix_planes.hpp"
#include "common/compiler.hpp"
#include "mkv128/box_tables.hpp"

#include <arm_neon.h>

namespace mkv::detail {
namespace {
using Vector = uint8x16_t;

MKV_INLINE Vector load(const Block& block) { return vld1q_u8(block.data()); }

// log 13 with a separate marker for zero, and the S-box outputs for the zero
// cases indexed by h - 0xc0 (see sbox): inverse(a) at 13 log a when b is
// zero, and inverse(b) << 4 at 16 + log b when a is zero.
struct ZeroTables {
    Block log13{};
    Byte zero[32]{};
    constexpr ZeroTables() {
        log13 = box_tables.log13;
        log13[0] = 0xd0;
        for (unsigned i = 0; i < 15; ++i) {
            // 7 = 1 / 13 mod 15.
            zero[i] = box_tables.inverse[box_tables.exp1[(7 * i) % 15]];
            zero[16 + i] = static_cast<Byte>(box_tables.inverse[box_tables.exp1[i]] << 4);
        }
    }
};
alignas(16) constexpr ZeroTables zero_tables{};

// The S-box tables and constants. The empty asm hides the constants from the
// compiler so that it keeps them in registers instead of re-materializing
// them with MOVI, which would take a vector pipe before every use. The
// tables stay visible: with 16 state planes there are too few registers to
// hold them all, and reloading a table from read-only memory uses a load
// pipe instead of spilling it to the stack. Pinning all tables as well took
// 1.6% more cycles on a Cortex-A76 with Clang 18 and GCC 16.
//
// Clang builds also pin the two exp tables: the batch kernel then took 8.6%
// fewer cycles on an in-order Cortex-A55 (584 to 534 per block) and 0.8%
// more on a Cortex-A76. GCC needs no help there (498 per block on the A55)
// and lost 4-6% on both cores with it.
struct Box {
    Vector log1, log13, exp1, exp11, mask, marker, reduction;
    uint8x16x2_t zero;
    MKV_INLINE Box()
        : log1(load(box_tables.log1)), log13(load(zero_tables.log13)), exp1(load(box_tables.exp1)),
          exp11(load(box_tables.exp11)), mask(vdupq_n_u8(15)), marker(vdupq_n_u8(0xc0)),
          reduction(vdupq_n_u8(0x2b)), zero(vld1q_u8_x2(zero_tables.zero)) {
        asm("" : "+w"(mask), "+w"(marker), "+w"(reduction));
#if defined(__clang__)
        asm("" : "+w"(exp1), "+w"(exp11));
#endif
    }
};

// The S-box without its 0x01 output offset in 15 instructions. It follows the
// AVX2 S-box, with h = 13 log a + log b and the low half computed as
// (h mod 15) + 13 log a, since 26 = 11 mod 15. TBL returns zero for any
// index from 16 up, and TBX keeps the destination byte for indices from 32
// up, which gives two shortcuts:
// - SLI joins the two nibbles of the product, so no pre-shifted tables;
// - log 0 is 0xc0 in the log b table and 0xd0 in the 13 log a table, so in
//   the zero cases h - 0xc0 is 13 log a (b zero), 16 + log b (a zero) or
//   0x3f (both). One TBX then replaces the zero product with the S-box
//   output from a 32-byte table. Otherwise h is at most 28 and h - 0xc0
//   wraps above 0x3f, so TBX keeps the product. A SUB and a TBX replace two
//   TBL, an SLI, a compare and a BSL; the CTR kernel took 11% fewer cycles
//   on a Cortex-A76.
MKV_INLINE Vector sbox(Vector x, const Box& t) {
    const auto b = vandq_u8(x, t.mask);
    const auto a = vshrq_n_u8(x, 4);
    const auto a_log13 = vqtbl1q_u8(t.log13, a);
    const auto high_log = vqaddq_u8(a_log13, vqtbl1q_u8(t.log1, b));
    const auto high_index = vminq_u8(high_log, vsubq_u8(high_log, t.mask));
    const auto low_log = vqaddq_u8(high_index, a_log13);
    const auto low_index = vminq_u8(low_log, vsubq_u8(low_log, t.mask));
    const auto product =
        vsliq_n_u8(vqtbl1q_u8(t.exp1, low_index), vqtbl1q_u8(t.exp11, high_index), 4);
    return vqtbx2q_u8(product, t.zero, vsubq_u8(high_log, t.marker));
}

// Multiplication by x in the LFSR field.
MKV_INLINE Vector xtime(Vector f, const Box& t) {
    return vaddq_u8(f, f) ^ (vcltzq_s8(vreinterpretq_s8_u8(f)) & t.reduction);
}

// The Ops of prefix_ctr: 16 blocks in byte planes.
struct Neon {
    using Vector = uint8x16_t;
    static constexpr unsigned width = 16;
    static constexpr bool xtime_offset = false;
    // Two words at a time leave enough of the 32 registers for the tables;
    // one or four measured 2% slower on a Cortex-A76.
    static constexpr unsigned group = 2;
    Box box;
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
    MKV_INLINE Vector xtime(Vector f) const { return detail::xtime(f, box); }
};

// One block: the four words of a round side by side in one register.
template <bool Canonical> MKV_INLINE Vector substitute(Vector x, const Box& t) {
    const auto y = sbox(x, t);
    if constexpr (Canonical)
        return y ^ vdupq_n_u8(1);
    return y;
}

alignas(16) constexpr Byte rotation[16] = {0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14};
alignas(16) constexpr Byte first_byte[16] = {0, 0, 0, 0, 4, 4, 4, 4, 8, 8, 8, 8, 12, 12, 12, 12};
alignas(16) constexpr std::uint32_t byte_masks[3][4] = {{0xff, 0xff, 0xff, 0xff},
                                                        {0xff00, 0xff00, 0xff00, 0xff00},
                                                        {0xff0000, 0xff0000, 0xff0000, 0xff0000}};

template <bool Canonical = false>
MKV_INLINE Vector local(Vector x, Vector first, Vector second, const Box& t) {
    x = vqtbl1q_u8(substitute<Canonical>(x ^ first, t), vld1q_u8(rotation));
    const auto index = vld1q_u8(first_byte);
    const auto one = vdupq_n_u8(1);
    auto a = vqtbl1q_u8(x, index);
    auto b = vqtbl1q_u8(x, vaddq_u8(index, one));
    auto c = vqtbl1q_u8(x, vaddq_u8(index, vaddq_u8(one, one)));
    auto d = vqtbl1q_u8(x, vaddq_u8(index, vdupq_n_u8(3)));
    for (unsigned step = 0; step < 4; ++step) {
        const auto next = a ^ c ^ d ^ xtime(b ^ d, t);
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
MKV_INLINE Vector layer(Vector x, Vector first, Vector second, const Box& t) {
    x = local<Canonical>(x, first, second, t);
    auto sum = x ^ vextq_u8(x, x, 8);
    sum ^= vreinterpretq_u8_u32(vrev64q_u32(vreinterpretq_u32_u8(sum)));
    return x ^ sum;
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
    const Box t;
    Vector x[Registers];
    for (unsigned j = 0; j < Registers; ++j)
        x[j] = load(counter_block(nonce, counter + j));
    for (unsigned r = 0; r < 18; r += 2) {
        const auto first = load(keys[r]), second = load(keys[r + 1]);
        MKV_UNROLL
        for (unsigned j = 0; j < Registers; ++j)
            x[j] = layer(x[j], first, second, t);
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
// neon_prepare_prefix on one nonce per register: the first round pair of
// words 0..2, and the second of word 3 after MixWords.
MKV_INLINE Vector prefix1(Vector counter0, Vector k0, Vector k1, Vector k2, Vector k3,
                          const Box& t) {
    const auto zero = vdupq_n_u8(0);
    const auto cached = local(counter0, k0, k1, t);
    const auto sum = cached ^ vextq_u8(cached, zero, 4) ^ vextq_u8(cached, zero, 8);
    const auto next = local(vextq_u8(zero, sum, 4), k2, k3, t);
    return vreinterpretq_u8_u32(
        vcopyq_laneq_u32(vreinterpretq_u32_u8(cached), 3, vreinterpretq_u32_u8(next), 3));
}
} // namespace

void neon_prepare_prefixes(const Block* keys, const Iv96* nonces, Block* prefixes,
                           std::size_t count) noexcept {
    const Box t;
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
    const Box t;
    auto cached = save(local(load(counter_block(nonce, 0)), load(keys[0]), load(keys[1]), t));
    Block next{};
    for (unsigned i = 0; i < 4; ++i)
        next[12 + i] = cached[i] ^ cached[4 + i] ^ cached[8 + i];
    next = save(local(load(next), load(keys[2]), load(keys[3]), t));
    for (unsigned i = 12; i < 16; ++i)
        cached[i] = next[i];
    return cached;
}

void neon_twice(const Block* first, Block* states) noexcept {
    // Two independent latency-bound chains, which the CPU overlaps.
    const Box t;
    const auto zero = vdupq_n_u8(0);
    auto a = layer<true>(load(states[0]), load(first[0]), zero, t);
    auto b = layer<true>(load(states[1]), load(first[1]), zero, t);
    states[0] = save(layer<true>(a, zero, zero, t));
    states[1] = save(layer<true>(b, zero, zero, t));
}

Block neon_block(const Block* schedule, Block state) noexcept {
    const Box t;
    auto x = load(state);
    for (unsigned round = 0; round < 18; round += 2)
        x = layer(x, load(schedule[round]), load(schedule[round + 1]), t);
    return save(x ^ load(schedule[18]));
}

void neon_prefix_ctr16(const Block* keys, const Iv96&, const Block& prefix, std::uint32_t counter,
                       Byte* out, const Byte* in) noexcept {
    prefix_ctr_from_keys<Neon>(keys, prefix, counter, out, in);
}

void neon_wide_keys(const Block* keys, std::uint32_t* wide) noexcept {
    make_wide_keys<Neon>(keys, wide);
}

void neon_lanes_ctr16(const std::uint32_t* wide, const Block* prefixes,
                      const std::uint32_t* counters, Byte* out) noexcept {
    lanes_ctr(Neon(), wide, prefixes, counters, out);
}

void neon_wide_ctr16(const std::uint32_t* wide, const Block& prefix, std::uint32_t counter,
                     Byte* out, const Byte* in) noexcept {
    prefix_ctr(Neon(), wide, prefix, counter, out, in);
}

// Exhaustive check of the NEON S-box against the reference definition.
bool neon_sbox_selftest() noexcept {
    const Box t;
    for (unsigned base = 0; base < 256; base += 16) {
        Block in, out;
        for (unsigned i = 0; i < 16; ++i)
            in[i] = static_cast<Byte>(base + i);
        out = save(sbox(load(in), t));
        for (unsigned i = 0; i < 16; ++i)
            if (out[i] != static_cast<Byte>(box(in[i]) ^ 1))
                return false;
    }
    return true;
}
} // namespace mkv::detail
