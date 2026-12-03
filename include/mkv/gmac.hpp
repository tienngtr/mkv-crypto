// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV_GMAC_HPP_Nd2xkT
#define INCLUDED_MKV_GMAC_HPP_Nd2xkT

#include <mkv/types.hpp>

#include <array>
#include <cstddef>
#include <optional>
#include <span>

namespace mkv {

// GMAC (NIST SP 800-38D) over MKV-128 with a 256-bit key, a 96-bit nonce
// and a 128-bit tag: GCM's authentication of data that is not encrypted.
// The tag equals that of mkv::Gcm sealing an empty plaintext with the data
// as AAD.
//
// Supply a unique nonce for every tag computed with the same key, including
// across objects and processes; a repeated nonce reveals the hash key and
// allows forgeries. A constructed object is immutable, so concurrent calls
// on it are allowed. Copies share no state, and the destructor wipes the
// key material.
class Gmac {
  public:
    using Nonce = std::array<Byte, 12>;
    using Tag = std::array<Byte, 16>;

    // Uses the fastest implementation available on this machine.
    explicit Gmac(std::span<const Byte, 32> key) noexcept;

    // Takes a key of any supported size (32 bytes so far) and, optionally,
    // the implementations to use. Returns nothing for a key of another size
    // or an implementation unavailable in this build or on this machine.
    [[nodiscard]] static std::optional<Gmac> create(std::span<const Byte> key) noexcept;
    [[nodiscard]] static std::optional<Gmac>
    create(std::span<const Byte> key, backend::Cipher cipher, backend::Ghash ghash) noexcept;

    Gmac(const Gmac& other) noexcept;
    Gmac& operator=(const Gmac& other) noexcept;
    ~Gmac() noexcept;

    // Returns the tag of data. Any size that fits in memory is within the
    // GCM limit of 2^64 - 1 bits.
    [[nodiscard]] Tag compute(std::span<const Byte, 12> nonce,
                              std::span<const Byte> data) const noexcept;

    // Whether tag is the tag of data, compared in constant time.
    [[nodiscard]] bool verify(std::span<const Byte, 12> nonce, std::span<const Byte> data,
                              std::span<const Byte, 16> tag) const noexcept;

    // The implementations in use. See <mkv/backend.hpp>.
    [[nodiscard]] backend::Cipher cipher() const noexcept;
    [[nodiscard]] backend::Ghash ghash() const noexcept;

  private:
    // Only Gmac can make a Passkey, so only create() can call the public
    // constructor below, which lets it build its result in place.
    class Passkey {
        friend class Gmac;
        Passkey() = default;
    };

  public:
    explicit Gmac(Passkey) noexcept {}

  private:
    // Opaque key context, the same as mkv::Gcm's. Its size is fixed so that
    // adding implementations does not change the layout of this class.
    static constexpr std::size_t storage_size = 576;
    alignas(64) std::byte storage_[storage_size];
};

} // namespace mkv

#endif // INCLUDED_MKV_GMAC_HPP_Nd2xkT
