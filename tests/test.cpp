// SPDX-License-Identifier: MIT
#include "fixtures.hpp"
#include "gcm/state.hpp"
#include "mkv128/mkv128.hpp"
#ifdef MKV_ARCH_X86
#include "arch/x86/kernels.hpp"
#endif

#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>

#include <algorithm>
#include <array>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
using namespace mkv;
using backend::Cipher;
using backend::Ghash;
using Nonce = Gcm::Nonce;
using Tag = Gcm::Tag;

void require(bool good, const char* message) {
    if (!good)
        throw std::runtime_error(message);
}

std::vector<Byte> hex(std::string_view input) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::vector<Byte> bytes;
    for (std::size_t i = 0; i < input.size(); i += 2)
        bytes.push_back(static_cast<Byte>(16 * digits.find(input[i]) + digits.find(input[i + 1])));
    return bytes;
}

Gcm make(const Key256& key, Cipher cipher, Ghash ghash) {
    auto gcm = Gcm::create(key, cipher, ghash);
    require(gcm.has_value(), "an available backend pair was rejected");
    return *gcm;
}

// Every available cipher/GHASH pair in this build and on this machine.
template <class F> unsigned for_each_backend(F f) {
    unsigned count = 0;
    for (auto cipher : backend::ciphers())
        for (auto ghash : backend::ghashes())
            if (backend::available(cipher) && backend::available(ghash)) {
                f(cipher, ghash);
                ++count;
            }
    return count;
}

// MKV-128-256 block test vector also used by the reference implementation.
void block_vector(Cipher cipher, const Key256& key) {
    Block plaintext;
    for (unsigned i = 0; i < plaintext.size(); ++i)
        plaintext[i] = static_cast<Byte>(255 - 17 * i);
    detail::Schedule keys;
    auto block = detail::portable_block;
    detail::expand(key, keys.data(), detail::portable_twice);
#ifdef MKV_ARCH_X86
    if (cipher != Cipher::portable) {
        block = detail::ssse3_block;
        detail::expand(key, keys.data(), detail::ssse3_twice);
        detail::fold_box_constant(keys.data());
    }
#endif
    (void)cipher;
    const auto ciphertext = block(keys.data(), plaintext);
    const auto known = hex("893f15625e29414002725c12781a7a34");
    require(std::equal(ciphertext.begin(), ciphertext.end(), known.begin()), "block KAT mismatch");
}

#ifdef MKV_ARCH_X86
// Each SIMD lane must match the portable block on the same counter,
// including carries across the counter bytes.
void simd_lanes(Cipher cipher, const Key256& key, const Nonce& nonce) {
    if (cipher == Cipher::portable)
        return;
    detail::Schedule keys, canonical;
    detail::expand(key, keys.data(), detail::ssse3_twice);
    detail::fold_box_constant(keys.data());
    detail::expand(key, canonical.data(), detail::portable_twice);
    const auto cache = detail::prepare_prefix(keys.data(), nonce);
    const auto bulk = cipher == Cipher::x86_avx2_prefix   ? detail::avx2_prefix_ctr32
                      : cipher == Cipher::x86_avx2        ? detail::avx2_ctr32
                      : cipher == Cipher::x86_gfni        ? detail::gfni_prefix_ctr32
                      : cipher == Cipher::x86_avx512_vbmi ? detail::vbmi_prefix_ctr64
                                                          : detail::ssse3_prefix_ctr16;
    const unsigned width = cipher == Cipher::x86_ssse3         ? 16
                           : cipher == Cipher::x86_avx512_vbmi ? 64
                                                               : 32;
    std::array<Byte, 1024> output;
    for (std::uint32_t first : {1u, 0xf0u, 0xfff0u, 0xfffff0u, 0xffffffe0u}) {
        bulk(keys.data(), nonce, cache, first, output.data(), nullptr);
        for (unsigned i = 0; i < width; ++i) {
            const auto expected =
                detail::portable_block(canonical.data(), detail::counter_block(nonce, first + i));
            require(std::equal(expected.begin(), expected.end(), output.begin() + 16 * i),
                    "SIMD lane or counter carry mismatch");
        }
    }
}
#endif

void fixtures_and_rejection(Cipher cipher, Ghash ghash) {
    Key256 key;
    Nonce nonce;
    std::array<Byte, 20> aad_bytes;
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i);
    for (unsigned i = 0; i < nonce.size(); ++i)
        nonce[i] = static_cast<Byte>(0x20 + i);
    for (unsigned i = 0; i < aad_bytes.size(); ++i)
        aad_bytes[i] = static_cast<Byte>(0x40 + i);

    const auto gcm = make(key, cipher, ghash);
    require(gcm.cipher() == cipher && gcm.ghash() == ghash,
            "created object reports other backends");
    for (const auto& sample : fixtures) {
        std::vector<Byte> input(sample.size);
        for (unsigned i = 0; i < sample.size; ++i)
            input[i] = static_cast<Byte>(7 + 13 * i);
        const auto aad = std::span<const Byte>(aad_bytes).first(sample.size ? aad_bytes.size() : 0);
        auto buffer = input;
        const auto tag = gcm.seal_in_place(nonce, buffer, aad);
        require(tag.has_value(), "seal rejected valid input");
        require(buffer == hex(sample.ciphertext), "reference ciphertext mismatch");
        const auto expected_tag = hex(sample.tag);
        require(std::equal(tag->begin(), tag->end(), expected_tag.begin()),
                "reference tag mismatch");

        const auto untouched = buffer;
        auto bad_tag = *tag;
        bad_tag.back() ^= 1;
        require(!gcm.open_in_place(nonce, buffer, bad_tag, aad), "forged tag accepted");
        require(buffer == untouched, "forgery modified output");
        if (sample.size) {
            buffer[0] ^= 1;
            const auto changed = buffer;
            require(!gcm.open_in_place(nonce, buffer, *tag, aad), "modified ciphertext accepted");
            require(buffer == changed, "modified ciphertext changed output");
            buffer = untouched;
            require(!gcm.open_in_place(nonce, buffer, *tag, aad.first(aad.size() - 1)),
                    "modified AAD accepted");
            require(buffer == untouched, "modified AAD changed output");
        }
        require(gcm.open_in_place(nonce, buffer, *tag, aad), "open rejected a valid tag");
        require(buffer == input, "in-place plaintext mismatch");
    }

    std::array<Byte, 64> data{};
    const auto whole = std::span<Byte>(data);
    require(!gcm.seal(nonce, whole.first(32), whole.last(31)), "mismatched sizes accepted");
    require(!gcm.seal(nonce, whole.first(48), whole.last(48)), "partial overlap accepted");
    require(!gcm.open(nonce, whole.first(48), whole.subspan(1, 48), Tag{}),
            "partial overlap accepted by open");
    require(gcm.seal(nonce, whole.first(32), whole.last(32)).has_value(),
            "adjacent buffers rejected");
    require(gcm.seal_in_place(nonce, {}).has_value(), "empty record rejected");

    block_vector(cipher, key);
#ifdef MKV_ARCH_X86
    simd_lanes(cipher, key, nonce);
#endif
}

void lengths() {
    constexpr std::uint64_t max_payload = (std::uint64_t{0xffffffff} - 1) * 16;
    require(detail::gcm_lengths_valid(0, max_payload), "maximum payload rejected");
    require(!detail::gcm_lengths_valid(0, max_payload + 1), "counter-overflow length accepted");
    require(!detail::gcm_lengths_valid(std::uint64_t{1} << 61, 0),
            "AAD bit length overflow accepted");
}

void dispatch() {
    const Gcm automatic(Key256{});
    require(backend::available(automatic.cipher()) && automatic.cipher() != Cipher::automatic,
            "automatic dispatch must resolve to an available cipher");
    require(backend::available(automatic.ghash()) && automatic.ghash() != Ghash::automatic,
            "automatic dispatch must resolve to an available GHASH");
    require(backend::ciphers().front() == Cipher::portable &&
                backend::ghashes().front() == Ghash::portable,
            "backend lists must start with the portable implementations");
    for (unsigned value = 0; value <= unsigned(Cipher::x86_avx512_vbmi); ++value) {
        const auto cipher = static_cast<Cipher>(value);
        const bool listed =
            std::ranges::find(backend::ciphers(), cipher) != backend::ciphers().end();
        require(listed || cipher == Cipher::automatic || !backend::available(cipher),
                "a cipher missing from the build reports as available");
        require(backend::available(cipher) ==
                    Gcm::create(Key256{}, cipher, Ghash::portable).has_value(),
                "create must succeed exactly for available ciphers");
        require(backend::name(cipher) != "unknown", "cipher without a name");
    }
    for (unsigned value = 0; value <= unsigned(Ghash::x86_vpclmul); ++value) {
        const auto ghash = static_cast<Ghash>(value);
        const bool listed =
            std::ranges::find(backend::ghashes(), ghash) != backend::ghashes().end();
        require(listed || ghash == Ghash::automatic || !backend::available(ghash),
                "a GHASH missing from the build reports as available");
        require(backend::available(ghash) ==
                    Gcm::create(Key256{}, Cipher::portable, ghash).has_value(),
                "create must succeed exactly for available GHASH implementations");
        require(backend::name(ghash) != "unknown", "GHASH without a name");
    }
}

void copies() {
    Key256 key{};
    key[0] = 1;
    const Nonce nonce{};
    std::array<Byte, 100> data{};
    std::optional<Gcm> original(std::in_place, key);
    const auto tag = original->seal_in_place(nonce, data);
    Gcm copy = *original;
    original.reset();
    require(tag && copy.open_in_place(nonce, data, *tag), "copy does not outlive its source");
    Gcm assigned(Key256{});
    assigned = copy;
    require(assigned.seal_in_place(nonce, data) == tag, "assigned copy uses another key");
}

void packets() {
    Key256 key{};
    Nonce nonce{};
    std::vector<Byte> input(4098), aad(96);
    for (unsigned i = 0; i < input.size(); ++i)
        input[i] = static_cast<Byte>((i * 137) ^ (i >> 3));
    for (unsigned i = 0; i < aad.size(); ++i)
        aad[i] = static_cast<Byte>(i * 19 + 11);
    for (unsigned i = 0; i < key.size(); ++i)
        key[i] = static_cast<Byte>(i * 13 + 71);

    const auto portable = make(key, Cipher::portable, Ghash::portable);
    std::vector<Gcm> candidates{Gcm(key)};
    for_each_backend([&](Cipher cipher, Ghash ghash) {
        if (cipher != Cipher::portable || ghash != Ghash::portable)
            candidates.push_back(make(key, cipher, ghash));
    });

    for (unsigned size :
         {1u,    63u,   64u,   65u,   79u,   80u,   81u,   239u,  240u,  241u, 255u, 256u,
          257u,  495u,  496u,  497u,  511u,  512u,  513u,  575u,  576u,  577u, 768u, 1007u,
          1008u, 1009u, 1023u, 1024u, 1025u, 1200u, 1400u, 1536u, 2048u, 4097u}) {
        std::vector<Byte> expected(size);
        // Vary the AAD length and deliberately use unaligned input and output.
        const auto associated =
            std::span<const Byte>(aad).subspan(1, size == 1400 ? 12 : size % (aad.size() - 1));
        const auto message = std::span<const Byte>(input).subspan(1, size);
        nonce = {
            0xa5, 0, 0, 0, 0, 0, 0, 0, 0, 0, static_cast<Byte>(size >> 8), static_cast<Byte>(size)};
        const auto expected_tag = portable.seal(nonce, message, expected, associated);
        require(expected_tag.has_value(), "portable seal failed");
        for (const auto& gcm : candidates) {
            std::vector<Byte> ciphertext(size + 2, 0xb3), plaintext(size + 2, 0xc7);
            const auto sealed = std::span<Byte>(ciphertext).subspan(1, size);
            const auto opened = std::span<Byte>(plaintext).subspan(1, size);
            const auto tag = gcm.seal(nonce, message, sealed, associated);
            require(tag == expected_tag && std::ranges::equal(expected, sealed),
                    "packet differs from portable path");
            require(ciphertext.front() == 0xb3 && ciphertext.back() == 0xb3,
                    "seal wrote outside packet");
            for (unsigned i = 0; i < tag->size(); ++i) {
                auto forged = *tag;
                forged[i] ^= 1;
                require(!gcm.open(nonce, sealed, opened, forged, associated),
                        "forged packet accepted");
            }
            require(
                std::all_of(plaintext.begin(), plaintext.end(), [](Byte x) { return x == 0xc7; }),
                "forged packet modified disjoint output");
            require(gcm.open(nonce, sealed, opened, *tag, associated), "packet open failed");
            require(std::ranges::equal(message, opened), "packet plaintext mismatch");
            require(plaintext.front() == 0xc7 && plaintext.back() == 0xc7,
                    "open wrote outside packet");
            require(gcm.open_in_place(nonce, sealed, *tag, associated),
                    "in-place packet open failed");
            require(ciphertext.front() == 0xb3 && ciphertext.back() == 0xb3 &&
                        std::ranges::equal(message, sealed),
                    "in-place packet plaintext mismatch");
        }
    }
}

template <class Backend>
void require_backend(std::span<const Backend> list, std::string_view wanted) {
    const auto found = std::ranges::find_if(
        list, [=](Backend candidate) { return backend::name(candidate) == wanted; });
    if (found == list.end())
        throw std::invalid_argument("backend not in this build: " + std::string(wanted));
    if (!backend::available(*found))
        throw std::runtime_error("required backend unavailable: " + std::string(wanted));
}
} // namespace

int main(int argc, char** argv) try {
    for (int argument = 1; argument < argc; ++argument) {
        const std::string_view option(argv[argument]);
        require((option == "--require-cipher" || option == "--require-ghash") &&
                    argument + 1 < argc,
                "usage: mkv_tests [--require-cipher NAME]... [--require-ghash NAME]...");
        const std::string_view wanted(argv[++argument]);
        if (option == "--require-cipher")
            require_backend(backend::ciphers(), wanted);
        else
            require_backend(backend::ghashes(), wanted);
    }
    const auto checked = for_each_backend(fixtures_and_rejection);
    lengths();
    dispatch();
    copies();
#ifdef MKV_ARCH_X86
    if (backend::available(Cipher::x86_avx2))
        require(detail::avx2_sbox_selftest(), "AVX2 S-box mismatch");
#endif
    packets();
    std::cout << "Passed " << checked << " cipher/GHASH configurations\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
