// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV_RAW_XTS_HPP_Zk4n7P
#define INCLUDED_MKV_RAW_XTS_HPP_Zk4n7P
// Unauthenticated modes live in mkv::raw. They detect no modification. Use
// them only as building blocks under separate authentication, and prefer
// mkv::Gcm otherwise.

#include <mkv/types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace mkv::raw {

// XTS (IEEE 1619, NIST SP 800-38E) over MKV-128 with two 256-bit keys, for
// storage that encrypts fixed data units such as disk sectors in place.
// Each data unit takes a 128-bit tweak, usually its number, and encrypts
// to the same size: units that are not a multiple of 16 bytes use
// ciphertext stealing. XTS hides data but not its changes: encrypting a
// unit again under the same tweak shows which 16-byte blocks changed, and
// an attacker can replace blocks or units with older ones undetected.
//
// A constructed object is immutable, so concurrent calls on it are allowed.
// Copies share no state, and the destructor wipes the key material.
class Xts {
  public:
    // The 256-bit data key followed by the 256-bit tweak key, as in IEEE
    // 1619, which calls it a 512-bit key.
    using Key512 = std::array<Byte, 64>;
    using Tweak = std::array<Byte, 16>;

    // The data unit sizes in bytes that encrypt and decrypt accept: from one
    // block to 2^20 blocks.
    static constexpr std::size_t min_data_unit = 16;
    static constexpr std::size_t max_data_unit = std::size_t{16} << 20;

    // Takes a key of any supported size (64 bytes so far) and uses the
    // fastest implementation available on this machine, or the requested
    // one. Returns nothing for a key of another size, if the two halves of
    // the key are equal, which SP 800-38E forbids, or if the implementation
    // is unavailable in this build or on this machine. There is no
    // constructor, since it could not report equal halves.
    [[nodiscard]] static std::optional<Xts> create(std::span<const Byte> key) noexcept;
    [[nodiscard]] static std::optional<Xts> create(std::span<const Byte> key,
                                                   backend::Cipher cipher) noexcept;

    // The tweak of data unit number n, as IEEE 1619 encodes it: n in
    // little-endian order in the low eight bytes.
    [[nodiscard]] static Tweak data_unit_tweak(std::uint64_t n) noexcept;

    Xts(const Xts& other) noexcept;
    Xts& operator=(const Xts& other) noexcept;
    ~Xts() noexcept;

    // Encrypts or decrypts one data unit from in to out, which must have the
    // same size, from min_data_unit to max_data_unit bytes, and be the same
    // buffer or disjoint. Returns false without writing otherwise.
    [[nodiscard]] bool encrypt(std::span<const Byte, 16> tweak, std::span<const Byte> in,
                               std::span<Byte> out) const noexcept;
    [[nodiscard]] bool decrypt(std::span<const Byte, 16> tweak, std::span<const Byte> in,
                               std::span<Byte> out) const noexcept;
    [[nodiscard]] bool encrypt_in_place(std::span<const Byte, 16> tweak,
                                        std::span<Byte> data) const noexcept;
    [[nodiscard]] bool decrypt_in_place(std::span<const Byte, 16> tweak,
                                        std::span<Byte> data) const noexcept;

    // Encrypts or decrypts consecutive data units of unit_size bytes, such
    // as the sectors of one disk request, numbered first_unit,
    // first_unit + 1, ... with the tweaks of data_unit_tweak: the same as
    // one call per unit, but faster for short units, since the units'
    // tweaks are encrypted together and batches run across units. in and
    // out must have the same size, a whole number of units, and be the same
    // buffer or disjoint; unit_size must be from min_data_unit to
    // max_data_unit, and the unit numbers must not pass 2^64 - 1. Returns
    // false without writing otherwise.
    [[nodiscard]] bool encrypt_units(std::uint64_t first_unit, std::size_t unit_size,
                                     std::span<const Byte> in, std::span<Byte> out) const noexcept;
    [[nodiscard]] bool decrypt_units(std::uint64_t first_unit, std::size_t unit_size,
                                     std::span<const Byte> in, std::span<Byte> out) const noexcept;
    [[nodiscard]] bool encrypt_units_in_place(std::uint64_t first_unit, std::size_t unit_size,
                                              std::span<Byte> data) const noexcept;
    [[nodiscard]] bool decrypt_units_in_place(std::uint64_t first_unit, std::size_t unit_size,
                                              std::span<Byte> data) const noexcept;

    // The implementation in use. See <mkv/backend.hpp>.
    [[nodiscard]] backend::Cipher cipher() const noexcept;

  private:
    // Only Xts can make a Passkey, so only create() can call the public
    // constructor below, which lets it build its result in place.
    class Passkey {
        friend class Xts;
        Passkey() = default;
    };

  public:
    explicit Xts(Passkey) noexcept {}

  private:
    // Opaque key context. Its size is fixed so that adding implementations
    // does not change the layout of this class.
    static constexpr std::size_t storage_size = 1280;
    alignas(64) std::byte storage_[storage_size];
};

} // namespace mkv::raw

#endif // INCLUDED_MKV_RAW_XTS_HPP_Zk4n7P
