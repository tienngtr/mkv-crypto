// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV_RAW_ECB_HPP_t2Rk8W
#define INCLUDED_MKV_RAW_ECB_HPP_t2Rk8W
// Unauthenticated modes live in mkv::raw. They detect no modification. Use
// them only as building blocks under separate authentication, and prefer
// mkv::Gcm otherwise.

#include <mkv/types.hpp>

#include <cstddef>
#include <optional>
#include <span>

namespace mkv::raw {

// The MKV-128 block cipher with a 256-bit key applied to each 16-byte block
// on its own (ECB, NIST SP 800-38A). Equal plaintext blocks give equal
// ciphertext blocks, so ECB reveals patterns in the data: use it only to
// build other constructions, such as key wrapping or a mode this library
// lacks, or for test vectors.
//
// A constructed object is immutable, so concurrent calls on it are allowed.
// Copies share no state, and the destructor wipes the key material.
class Ecb {
  public:
    // Uses the fastest implementation available on this machine.
    explicit Ecb(std::span<const Byte, 32> key) noexcept;

    // Takes a key of any supported size (32 bytes so far) and, optionally,
    // the implementation to use. Returns nothing for a key of another size
    // or an implementation unavailable in this build or on this machine.
    [[nodiscard]] static std::optional<Ecb> create(std::span<const Byte> key) noexcept;
    [[nodiscard]] static std::optional<Ecb> create(std::span<const Byte> key,
                                                   backend::Cipher cipher) noexcept;

    Ecb(const Ecb& other) noexcept;
    Ecb& operator=(const Ecb& other) noexcept;
    ~Ecb() noexcept;

    // Encrypts or decrypts each block of in to out, which must have the same
    // size, a multiple of 16 bytes, and be the same buffer or disjoint.
    // Returns false without writing otherwise.
    [[nodiscard]] bool encrypt(std::span<const Byte> in, std::span<Byte> out) const noexcept;
    [[nodiscard]] bool decrypt(std::span<const Byte> in, std::span<Byte> out) const noexcept;
    [[nodiscard]] bool encrypt_in_place(std::span<Byte> data) const noexcept;
    [[nodiscard]] bool decrypt_in_place(std::span<Byte> data) const noexcept;

    // The implementation in use. See <mkv/backend.hpp>.
    [[nodiscard]] backend::Cipher cipher() const noexcept;

  private:
    // Only Ecb can make a Passkey, so only create() can call the public
    // constructor below, which lets it build its result in place.
    class Passkey {
        friend class Ecb;
        Passkey() = default;
    };

  public:
    explicit Ecb(Passkey) noexcept {}

  private:
    // Opaque key context. Its size is fixed so that adding implementations
    // does not change the layout of this class.
    static constexpr std::size_t storage_size = 832;
    alignas(64) std::byte storage_[storage_size];
};

} // namespace mkv::raw

#endif // INCLUDED_MKV_RAW_ECB_HPP_t2Rk8W
