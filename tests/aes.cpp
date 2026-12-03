// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include "aes.hpp"

namespace mkv::test::aes {
namespace {

constexpr Byte xtime(Byte x) { return static_cast<Byte>((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }

// The S-box: multiplicative inverse in GF(2^8) followed by the affine map.
// The inverse uses logarithms to the generator 3.
constexpr std::array<Byte, 256> make_sbox() {
    std::array<Byte, 256> exp{}, log{}, box{};
    Byte x = 1;
    for (unsigned i = 0; i < 255; ++i) {
        exp[i] = x;
        log[x] = static_cast<Byte>(i);
        x = static_cast<Byte>(x ^ xtime(x));
    }
    for (unsigned v = 0; v < 256; ++v) {
        const unsigned inverse = v ? exp[(255 - log[v]) % 255] : 0;
        unsigned s = inverse;
        for (unsigned shift = 1; shift <= 4; ++shift)
            s ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xff;
        box[v] = static_cast<Byte>(s ^ 0x63);
    }
    return box;
}

constexpr auto sbox = make_sbox();

constexpr std::array<Byte, 256> make_inverse_sbox() {
    std::array<Byte, 256> inverse{};
    for (unsigned v = 0; v < 256; ++v)
        inverse[sbox[v]] = static_cast<Byte>(v);
    return inverse;
}

constexpr auto inverse_sbox = make_inverse_sbox();

constexpr Byte multiply(Byte a, Byte b) {
    Byte product = 0;
    for (; b; b >>= 1, a = xtime(a))
        if (b & 1)
            product ^= a;
    return product;
}

} // namespace

bool expand(std::span<const Byte> key, Schedule& schedule) {
    const unsigned nk = static_cast<unsigned>(key.size() / 4);
    if (key.size() != 16 && key.size() != 24 && key.size() != 32)
        return false;
    schedule.rounds = nk + 6;
    std::array<Byte, 4 * 4 * 15> words{};
    for (unsigned i = 0; i < key.size(); ++i)
        words[i] = key[i];
    Byte rcon = 1;
    for (unsigned i = nk; i < 4 * (schedule.rounds + 1); ++i) {
        Byte t[4] = {words[4 * i - 4], words[4 * i - 3], words[4 * i - 2], words[4 * i - 1]};
        if (i % nk == 0) {
            const Byte first = t[0];
            t[0] = static_cast<Byte>(sbox[t[1]] ^ rcon);
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[first];
            rcon = xtime(rcon);
        } else if (nk > 6 && i % nk == 4) {
            for (auto& b : t)
                b = sbox[b];
        }
        for (unsigned j = 0; j < 4; ++j)
            words[4 * i + j] = static_cast<Byte>(words[4 * (i - nk) + j] ^ t[j]);
    }
    for (unsigned r = 0; r <= schedule.rounds; ++r)
        for (unsigned j = 0; j < 16; ++j)
            schedule.keys[r][j] = words[16 * r + j];
    return true;
}

Block encrypt(const Schedule& schedule, Block state) {
    for (unsigned j = 0; j < 16; ++j)
        state[j] ^= schedule.keys[0][j];
    for (unsigned round = 1; round <= schedule.rounds; ++round) {
        Block shifted;
        // SubBytes and ShiftRows. Byte j is row j % 4 of column j / 4.
        for (unsigned j = 0; j < 16; ++j)
            shifted[j] = sbox[state[(j + 4 * (j % 4)) % 16]];
        if (round != schedule.rounds) {
            for (unsigned c = 0; c < 4; ++c) {
                const Byte* a = &shifted[4 * c];
                const Byte s0 = a[0], s1 = a[1], s2 = a[2], s3 = a[3];
                state[4 * c] = static_cast<Byte>(xtime(s0) ^ xtime(s1) ^ s1 ^ s2 ^ s3);
                state[4 * c + 1] = static_cast<Byte>(s0 ^ xtime(s1) ^ xtime(s2) ^ s2 ^ s3);
                state[4 * c + 2] = static_cast<Byte>(s0 ^ s1 ^ xtime(s2) ^ xtime(s3) ^ s3);
                state[4 * c + 3] = static_cast<Byte>(xtime(s0) ^ s0 ^ s1 ^ s2 ^ xtime(s3));
            }
        } else {
            state = shifted;
        }
        for (unsigned j = 0; j < 16; ++j)
            state[j] ^= schedule.keys[round][j];
    }
    return state;
}

Block decrypt(const Schedule& schedule, Block state) {
    for (unsigned j = 0; j < 16; ++j)
        state[j] ^= schedule.keys[schedule.rounds][j];
    for (unsigned round = schedule.rounds; round-- > 0;) {
        // InvShiftRows and InvSubBytes, then the round key and InvMixColumns.
        Block shifted;
        for (unsigned j = 0; j < 16; ++j)
            shifted[(j + 4 * (j % 4)) % 16] = inverse_sbox[state[j]];
        for (unsigned j = 0; j < 16; ++j)
            shifted[j] ^= schedule.keys[round][j];
        if (round == 0)
            return shifted;
        for (unsigned c = 0; c < 4; ++c) {
            const Byte* a = &shifted[4 * c];
            for (unsigned r = 0; r < 4; ++r)
                state[4 * c + r] =
                    static_cast<Byte>(multiply(a[r], 14) ^ multiply(a[(r + 1) % 4], 11) ^
                                      multiply(a[(r + 2) % 4], 13) ^ multiply(a[(r + 3) % 4], 9));
        }
    }
    return state;
}

} // namespace mkv::test::aes
