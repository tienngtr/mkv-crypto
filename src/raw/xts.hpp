// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_RAW_XTS_HPP_e8Lq3T
#define INCLUDED_RAW_XTS_HPP_e8Lq3T
// XTS (IEEE 1619, NIST SP 800-38E) over a block cipher state for the data
// key and a cipher state for the tweak key. Separate from the public class
// so that the tests can run it with AES.

#include "engine/engine.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace mkv::detail {

// The largest data unit: 2^20 blocks, as SP 800-38E requires.
inline constexpr std::size_t xts_max_bytes = std::size_t{16} << 20;

// Whether XTS takes a data unit of size bytes: at least one block, for
// ciphertext stealing, and at most xts_max_bytes.
inline bool xts_size_valid(std::size_t size) noexcept {
    return size >= 16 && size <= xts_max_bytes;
}

// Encrypt or decrypt a data unit whose size xts_size_valid accepts, from in
// to out, which is in itself or disjoint from it. tweak is the 128-bit
// tweak value before encryption with the tweak key.
void xts_encrypt(const BlockCipherState& data, const CipherState& tweak_cipher, const Block& tweak,
                 std::span<const Byte> in, std::span<Byte> out) noexcept;
void xts_decrypt(const BlockCipherState& data, const CipherState& tweak_cipher, const Block& tweak,
                 std::span<const Byte> in, std::span<Byte> out) noexcept;

// The same for consecutive data units of unit_size bytes, whose size
// xts_size_valid accepts, numbered first_unit, first_unit + 1, ... in
// IEEE 1619's little-endian tweak encoding without passing 2^64 - 1; in
// holds a whole number of them. tweak_blocks, the tweak cipher's batch
// function, encrypts the tweaks of many units at once if it is not null,
// and the data cipher's batches run across unit boundaries.
void xts_encrypt_units(const BlockCipherState& data, const CipherState& tweak_cipher,
                       BlocksFunction tweak_blocks, std::uint64_t first_unit, std::size_t unit_size,
                       std::span<const Byte> in, std::span<Byte> out) noexcept;
void xts_decrypt_units(const BlockCipherState& data, const CipherState& tweak_cipher,
                       BlocksFunction tweak_blocks, std::uint64_t first_unit, std::size_t unit_size,
                       std::span<const Byte> in, std::span<Byte> out) noexcept;

} // namespace mkv::detail

#endif // INCLUDED_RAW_XTS_HPP_e8Lq3T
