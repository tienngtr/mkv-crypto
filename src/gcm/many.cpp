// SPDX-License-Identifier: MIT
// Sealing and opening several packets, with short packets sharing lane
// batches.
#include "common/bytes.hpp"
#include "engine/lane_packer.hpp"
#include "gcm/state.hpp"

#include <algorithm>
#include <array>

namespace mkv::detail::gcm {

namespace {

// Packets of up to two batches of blocks, with the tag mask, share lane
// batches. Larger ones lose more to the separate keystream pass than they
// gain from a shared last batch: 1,400-byte packets sealed 7% slower in
// shared AVX2 batches on Zen 3+, while 512-byte packets sealed 5% faster
// and 256-byte packets 15% faster on a Cortex-A76.
bool fits_lanes(const LaneBatch* lanes, std::size_t size) noexcept {
    return lanes && (size + 15) / 16 + 1 <= 2 * std::size_t(lanes->width);
}

// The input and output of a request, and the result of handling it alone.
std::span<const Byte> input(const Gcm::SealRequest& r) noexcept { return r.plaintext; }

std::span<const Byte> input(const Gcm::OpenRequest& r) noexcept { return r.ciphertext; }

std::span<Byte> output(const Gcm::SealRequest& r) noexcept { return r.ciphertext; }

std::span<Byte> output(const Gcm::OpenRequest& r) noexcept { return r.plaintext; }

void handle_alone(const State& state, Gcm::SealRequest& r) noexcept {
    r.tag = seal(state, r.nonce, r.plaintext, r.ciphertext, r.aad);
}

void handle_alone(const State& state, Gcm::OpenRequest& r) noexcept {
    r.authentic = open(state, r.nonce, r.ciphertext, r.tag, r.plaintext, r.aad);
}

// Requests per chunk, whose prefixes are computed together.
constexpr std::size_t chunk_size = 64;

// Splits requests into chunks. In each chunk, requests that cannot share
// lane batches are handled alone, and shared(members, prefixes) gets the
// others with the engine's prefixes of their nonces, computed several at a
// time when the engine can.
template <class Request, class Shared>
void in_chunks(const State& state, std::span<Request> requests, Shared shared) noexcept {
    const auto& cipher = state.cipher;
    std::array<Request*, chunk_size> members;
    std::array<Iv96, chunk_size> nonces;
    alignas(16) std::array<Block, chunk_size> prefixes;
    for (std::size_t start = 0; start < requests.size(); start += chunk_size) {
        const auto chunk = requests.subspan(start, std::min(chunk_size, requests.size() - start));
        std::size_t count = 0;
        for (auto& r : chunk) {
            if (fits_lanes(cipher.engine.lanes, input(r).size()) &&
                arguments_valid(input(r), output(r), r.aad)) {
                nonces[count] = r.nonce;
                members[count++] = &r;
            } else {
                handle_alone(state, r);
            }
        }
        if (!count)
            continue;
        if (cipher.engine.prefixes) {
            cipher.engine.prefixes(cipher.keys.data(), nonces.data(), prefixes.data(), count);
        } else {
            for (std::size_t k = 0; k < count; ++k)
                prefixes[k] = cipher.engine.prefix(cipher.keys.data(), nonces[k]);
        }
        shared(std::span(members).first(count), std::span<const Block>(prefixes).first(count));
    }
    secure_zero(prefixes.data(), sizeof(prefixes));
}

// The payload bytes for counter c (from payload_counter) of a packet.
std::size_t offset_of(std::uint32_t counter) noexcept {
    return 16 * std::size_t(counter - payload_counter);
}

template <class Span> Span block_of(Span bytes, std::uint32_t counter) noexcept {
    const auto offset = offset_of(counter);
    return bytes.subspan(offset, std::min<std::size_t>(16, bytes.size() - offset));
}

std::uint32_t last_counter(std::size_t size) noexcept {
    return static_cast<std::uint32_t>(1 + (size + 15) / 16);
}

} // namespace

std::size_t seal_many(const State& state, std::span<Gcm::SealRequest> requests) noexcept {
    // The tag field holds E(J0) until the ciphertext is complete.
    auto handler = [](Gcm::SealRequest& r, std::uint32_t counter, const Byte* stream) {
        if (counter == 1) {
            r.tag.emplace();
            std::copy_n(stream, 16, r.tag->data());
            return;
        }
        const auto in = block_of(r.plaintext, counter);
        xor_bytes(block_of(r.ciphertext, counter).data(), in.data(), stream, in.size());
    };
    std::optional<LanePacker<Gcm::SealRequest, decltype(handler)>> packer;
    in_chunks(state, requests,
              [&](std::span<Gcm::SealRequest*> members, std::span<const Block> prefixes) {
                  if (!packer)
                      packer.emplace(state.cipher, handler);
                  for (std::size_t k = 0; k < members.size(); ++k) {
                      const auto last = last_counter(members[k]->plaintext.size());
                      for (std::uint32_t c = 1; c <= last; ++c)
                          packer->add(*members[k], prefixes[k], c);
                  }
                  packer->flush();
                  for (auto* r : members)
                      r->tag = xor_block(authenticate(state, r->aad, r->ciphertext), *r->tag);
              });
    return static_cast<std::size_t>(
        std::ranges::count_if(requests, [](const auto& r) { return r.tag.has_value(); }));
}

std::size_t open_many(const State& state, std::span<Gcm::OpenRequest> requests) noexcept {
    // First every tag mask, one lane per packet, and the verification; then
    // payload keystream for the authentic packets only. No plaintext is
    // written before its packet's tag is verified, and a forged packet costs
    // one lane.
    auto verify = [&state](Gcm::OpenRequest& r, std::uint32_t, const Byte* stream) {
        Block mask;
        std::copy_n(stream, 16, mask.data());
        r.authentic = tags_equal(xor_block(authenticate(state, r.aad, r.ciphertext), mask), r.tag);
    };
    auto decrypt = [](Gcm::OpenRequest& r, std::uint32_t counter, const Byte* stream) {
        const auto in = block_of(r.ciphertext, counter);
        xor_bytes(block_of(r.plaintext, counter).data(), in.data(), stream, in.size());
    };
    std::optional<LanePacker<Gcm::OpenRequest, decltype(verify)>> masks;
    std::optional<LanePacker<Gcm::OpenRequest, decltype(decrypt)>> payload;
    in_chunks(state, requests,
              [&](std::span<Gcm::OpenRequest*> members, std::span<const Block> prefixes) {
                  if (!masks) {
                      masks.emplace(state.cipher, verify);
                      payload.emplace(state.cipher, decrypt);
                  }
                  for (std::size_t k = 0; k < members.size(); ++k)
                      masks->add(*members[k], prefixes[k], 1);
                  masks->flush();
                  for (std::size_t k = 0; k < members.size(); ++k) {
                      if (!members[k]->authentic)
                          continue;
                      const auto last = last_counter(members[k]->ciphertext.size());
                      for (auto c = payload_counter; c <= last; ++c)
                          payload->add(*members[k], prefixes[k], c);
                  }
              });
    if (payload)
        payload->flush();
    return static_cast<std::size_t>(
        std::ranges::count_if(requests, [](const auto& r) { return r.authentic; }));
}

} // namespace mkv::detail::gcm
