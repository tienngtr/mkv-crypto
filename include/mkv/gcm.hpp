// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV_GCM_HPP_8S93HA
#define INCLUDED_MKV_GCM_HPP_8S93HA

#include <mkv/types.hpp>

#include <array>
#include <cstddef>
#include <optional>
#include <span>

namespace mkv {
namespace backend {

// Defined in <mkv/backend.hpp>, which is needed only to choose a specific
// implementation, for example in tests and benchmarks.
enum class Cipher : std::uint8_t;
enum class Ghash : std::uint8_t;

} // namespace backend

// GCM (NIST SP 800-38D) over MKV-128 with a 256-bit key, a 96-bit nonce and
// a 128-bit tag.
//
// Supply a unique nonce for every seal with the same key, including across
// objects and processes; the caller manages nonce allocation. A constructed
// object is immutable, so concurrent calls on it are allowed. Copies share
// no state, and the destructor wipes the key material.
//
// Input and output must be either the same buffer or disjoint. Pass the same
// AAD, if any, to seal and open. Open verifies the full tag before writing
// any plaintext and leaves the output untouched on failure.
class Gcm {
  public:
    using Nonce = std::array<Byte, 12>;
    using Tag = std::array<Byte, 16>;

    // Uses the fastest implementation available on this machine.
    explicit Gcm(const Key256& key) noexcept;

    // Uses the requested implementations. Returns nothing if either one is
    // unavailable in this build or on this machine.
    [[nodiscard]] static std::optional<Gcm> create(const Key256& key, backend::Cipher cipher,
                                                   backend::Ghash ghash) noexcept;

    Gcm(const Gcm& other) noexcept;
    Gcm& operator=(const Gcm& other) noexcept;
    ~Gcm() noexcept;

    // Encrypts plaintext into ciphertext, which must have the same size, and
    // returns the tag. Returns nothing for invalid arguments: mismatched
    // sizes, partially overlapping buffers or lengths beyond the GCM limits.
    [[nodiscard]] std::optional<Tag> seal(const Nonce& nonce, std::span<const Byte> plaintext,
                                          std::span<Byte> ciphertext,
                                          std::span<const Byte> aad = {}) const noexcept;
    [[nodiscard]] std::optional<Tag> seal_in_place(const Nonce& nonce, std::span<Byte> data,
                                                   std::span<const Byte> aad = {}) const noexcept;

    // Verifies the tag and decrypts ciphertext into plaintext, which must
    // have the same size. Returns false for a wrong tag or invalid arguments.
    [[nodiscard]] bool open(const Nonce& nonce, std::span<const Byte> ciphertext,
                            std::span<Byte> plaintext, const Tag& tag,
                            std::span<const Byte> aad = {}) const noexcept;
    [[nodiscard]] bool open_in_place(const Nonce& nonce, std::span<Byte> data, const Tag& tag,
                                     std::span<const Byte> aad = {}) const noexcept;

    // One packet for seal_many. tag receives the result of seal.
    struct SealRequest {
        Nonce nonce;
        std::span<const Byte> plaintext;
        std::span<Byte> ciphertext;
        std::span<const Byte> aad = {};
        std::optional<Tag> tag = {};
    };

    // One packet for open_many. authentic receives the result of open.
    struct OpenRequest {
        Nonce nonce;
        std::span<const Byte> ciphertext;
        std::span<Byte> plaintext;
        Tag tag;
        std::span<const Byte> aad = {};
        bool authentic = false;
    };

    // Seal or open every request as seal and open would, and return the
    // number that succeeded. Short packets share keystream batches, which
    // is several times faster than separate calls for packets of a few
    // hundred bytes or less. Each request's input and output must be the
    // same buffer or disjoint, and no buffer may overlap another request's
    // output. open_many verifies each tag before writing any of that
    // packet's plaintext and leaves the output of a forged packet untouched.
    std::size_t seal_many(std::span<SealRequest> requests) const noexcept;
    std::size_t open_many(std::span<OpenRequest> requests) const noexcept;

    // The implementations in use. See <mkv/backend.hpp>.
    [[nodiscard]] backend::Cipher cipher() const noexcept;
    [[nodiscard]] backend::Ghash ghash() const noexcept;

  private:
    // Only Gcm can make a Passkey, so only create() can call the public
    // constructor below, which lets it build its result in place.
    class Passkey {
        friend class Gcm;
        Passkey() = default;
    };

  public:
    explicit Gcm(Passkey) noexcept {}

  private:
    // Opaque key context. Its size is fixed so that adding implementations
    // does not change the layout of this class.
    static constexpr std::size_t storage_size = 576;
    alignas(64) std::byte storage_[storage_size];
};

} // namespace mkv

#endif // INCLUDED_MKV_GCM_HPP_8S93HA
