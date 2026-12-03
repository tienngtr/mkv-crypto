// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV_RAW_CTR_HPP_gG7g39
#define INCLUDED_MKV_RAW_CTR_HPP_gG7g39
// Unauthenticated modes live in mkv::raw. They detect no modification: an
// attacker who flips ciphertext bits flips the same plaintext bits. Use them
// only as building blocks under separate authentication, and prefer
// mkv::Gcm otherwise.

#include <mkv/types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace mkv::raw {

// CTR (NIST SP 800-38A) over MKV-128 with a 256-bit key. Counter blocks are
// a 96-bit nonce followed by a 32-bit big-endian block counter, as in GCM:
// block i of the data takes the keystream of counter + i.
//
// Never use a counter block twice with the same key, including across
// objects and processes: two messages under the same keystream reveal the
// XOR of their plaintexts. A constructed object is immutable, so concurrent
// calls on it are allowed. Copies share no state, and the destructor wipes
// the key material.
class Ctr {
  public:
    using Nonce = std::array<Byte, 12>;

    // Uses the fastest implementation available on this machine.
    explicit Ctr(std::span<const Byte, 32> key) noexcept;

    // Takes a key of any supported size (32 bytes so far) and, optionally,
    // the implementation to use. Returns nothing for a key of another size
    // or an implementation unavailable in this build or on this machine.
    [[nodiscard]] static std::optional<Ctr> create(std::span<const Byte> key) noexcept;
    [[nodiscard]] static std::optional<Ctr> create(std::span<const Byte> key,
                                                   backend::Cipher cipher) noexcept;

    Ctr(const Ctr& other) noexcept;
    Ctr& operator=(const Ctr& other) noexcept;
    ~Ctr() noexcept;

    // Writes in XOR the keystream from block `counter` on to out, which must
    // have the same size and be the same buffer or disjoint. Encryption and
    // decryption are the same operation. Returns false without writing for
    // mismatched sizes, partially overlapping buffers, or data that would
    // need a counter past 2^32 - 1; the counter never wraps.
    //
    // To continue a message in another call, end the previous call on a
    // block boundary and add its size / 16 to the counter.
    [[nodiscard]] bool apply_keystream(std::span<const Byte, 12> nonce, std::uint32_t counter,
                                       std::span<const Byte> in,
                                       std::span<Byte> out) const noexcept;
    [[nodiscard]] bool apply_keystream_in_place(std::span<const Byte, 12> nonce,
                                                std::uint32_t counter,
                                                std::span<Byte> data) const noexcept;

    // The implementation in use. See <mkv/backend.hpp>.
    [[nodiscard]] backend::Cipher cipher() const noexcept;

  private:
    // Only Ctr can make a Passkey, so only create() can call the public
    // constructor below, which lets it build its result in place.
    class Passkey {
        friend class Ctr;
        Passkey() = default;
    };

  public:
    explicit Ctr(Passkey) noexcept {}

  private:
    // Opaque key context. Its size is fixed so that adding implementations
    // does not change the layout of this class.
    static constexpr std::size_t storage_size = 448;
    alignas(64) std::byte storage_[storage_size];
};

} // namespace mkv::raw

#endif // INCLUDED_MKV_RAW_CTR_HPP_gG7g39
