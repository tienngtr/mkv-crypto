// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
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
// and 256-byte packets 15% faster on a Cortex-A76. The last counter of such
// a packet, 1 + its blocks, is at most 2 * width and fits the one-byte
// counters of the lane batches.
static_assert(2 * max_batch_width <= 255);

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

// A request that shares lane batches, and the tag mask E(J0) of its nonce
// once computed.
template <class Request> struct Member {
    Request* request;
    Block mask;
};

// Splits requests into chunks. In each chunk, requests that cannot share
// lane batches are handled alone, and shared(members, prefixes) gets the
// others with the engine's prefixes of their nonces, computed several at a
// time when the engine can.
template <class Request, class Shared>
void in_chunks(const State& state, std::span<Request> requests, Shared shared) noexcept {
    const auto& cipher = state.cipher;
    std::array<Member<Request>, chunk_size> members;
    std::array<Iv96, chunk_size> nonces;
    alignas(16) std::array<Block, chunk_size> prefixes;
    for (std::size_t start = 0; start < requests.size(); start += chunk_size) {
        const auto chunk = requests.subspan(start, std::min(chunk_size, requests.size() - start));
        std::size_t count = 0;
        for (auto& r : chunk) {
            if (fits_lanes(cipher.engine.lanes, input(r).size()) &&
                arguments_valid(input(r), output(r), r.aad)) {
                nonces[count] = r.nonce;
                members[count++].request = &r;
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
    secure_zero(members.data(), sizeof(members));
}

// Calls finish(member, tag) with the tag of each member's packet: the GHASH
// of its AAD and ciphertext XORed with its mask. The GHASH inputs of short
// packets are all written before the first of them is hashed: a load that
// spans several recent stores waits for them to complete, and the hashes of
// different packets can then overlap.
template <class Request, class Finish>
void tag_members(const State& state, std::span<Member<Request>> members, Finish finish) noexcept {
    // Big enough that the hashes start after the writes, small enough for
    // the stack: 1 KiB took as few cycles on Zen 3+ as 4 KiB, which cost
    // 3 KiB more stack in seal_many and open_many.
    constexpr std::size_t capacity = 1024;
    static_assert(capacity >= hash_input_bytes);
    alignas(32) std::array<Byte, capacity> inputs;
    std::array<std::uint8_t, chunk_size> blocks;
    for (std::size_t first = 0; first < members.size();) {
        std::size_t used = 0, end = first;
        for (; end < members.size() && used + hash_input_bytes <= capacity; ++end) {
            const auto& r = *members[end].request;
            blocks[end] = single_pass(r.aad, r.ciphertext)
                              ? static_cast<std::uint8_t>(
                                    hash_input(inputs.data() + used, r.aad, r.ciphertext))
                              : 0;
            used += 16 * std::size_t(blocks[end]);
        }
        const Byte* at = inputs.data();
        for (auto k = first; k < end; ++k) {
            auto& member = members[k];
            Block hash{};
            if (blocks[k]) {
                state.ghash(hash, state.powers.data(), at, blocks[k]);
                at += 16 * std::size_t(blocks[k]);
            } else {
                hash = authenticate(state, member.request->aad, member.request->ciphertext);
            }
            finish(member, xor_block(hash, member.mask));
        }
        // Cleared like the buffer of authenticate.
        secure_zero(inputs.data(), used);
        first = end;
    }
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
    using SealMember = Member<Gcm::SealRequest>;
    auto handler = [](SealMember& member, std::uint32_t counter, const Byte* stream) {
        if (counter == 1) {
            std::copy_n(stream, 16, member.mask.data());
            return;
        }
        const auto& r = *member.request;
        const auto in = block_of(r.plaintext, counter);
        xor_bytes(block_of(r.ciphertext, counter).data(), in.data(), stream, in.size());
    };
    std::optional<LanePacker<SealMember, decltype(handler)>> packer;
    in_chunks(state, requests, [&](std::span<SealMember> members, std::span<const Block> prefixes) {
        if (!packer)
            packer.emplace(state.cipher, handler);
        for (std::size_t k = 0; k < members.size(); ++k) {
            packer->add(members[k], prefixes[k], 1,
                        last_counter(members[k].request->plaintext.size()));
        }
        packer->flush();
        tag_members(state, members,
                    [](SealMember& member, const Block& tag) { member.request->tag = tag; });
    });
    return static_cast<std::size_t>(
        std::ranges::count_if(requests, [](const auto& r) { return r.tag.has_value(); }));
}

std::size_t open_many(const State& state, std::span<Gcm::OpenRequest> requests) noexcept {
    // First every tag mask, one lane per packet, and the verification; then
    // payload keystream for the authentic packets only. No plaintext is
    // written before its packet's tag is verified, and a forged packet costs
    // one lane.
    using OpenMember = Member<Gcm::OpenRequest>;
    auto mask = [](OpenMember& member, std::uint32_t, const Byte* stream) {
        std::copy_n(stream, 16, member.mask.data());
    };
    auto decrypt = [](Gcm::OpenRequest& r, std::uint32_t counter, const Byte* stream) {
        const auto in = block_of(r.ciphertext, counter);
        xor_bytes(block_of(r.plaintext, counter).data(), in.data(), stream, in.size());
    };
    std::optional<LanePacker<OpenMember, decltype(mask)>> masks;
    std::optional<LanePacker<Gcm::OpenRequest, decltype(decrypt)>> payload;
    in_chunks(state, requests, [&](std::span<OpenMember> members, std::span<const Block> prefixes) {
        if (!masks) {
            masks.emplace(state.cipher, mask);
            payload.emplace(state.cipher, decrypt);
        }
        for (std::size_t k = 0; k < members.size(); ++k)
            masks->add(members[k], prefixes[k], 1, 1);
        masks->flush();
        tag_members(state, members, [](OpenMember& member, const Block& tag) {
            member.request->authentic = tags_equal(tag, member.request->tag);
        });
        for (std::size_t k = 0; k < members.size(); ++k) {
            auto& r = *members[k].request;
            if (!r.authentic)
                continue;
            payload->add(r, prefixes[k], payload_counter, last_counter(r.ciphertext.size()));
        }
    });
    if (payload)
        payload->flush();
    return static_cast<std::size_t>(
        std::ranges::count_if(requests, [](const auto& r) { return r.authentic; }));
}

} // namespace mkv::detail::gcm
