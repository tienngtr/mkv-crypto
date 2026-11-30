// SPDX-License-Identifier: MIT
#include "arch/dispatch.hpp"
#include "common/compiler.hpp"
#include "gcm/state.hpp"

#include <algorithm>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <type_traits>

namespace mkv {
namespace detail {
namespace {

void encode_length(Byte* out, std::uint64_t bits) noexcept { store_be64(out, bits); }

// Exactly in-place or disjoint. std::less gives a total order on pointers.
bool same_or_disjoint(const Byte* in, const Byte* out, std::size_t size) noexcept {
    if (size == 0 || in == out)
        return true;
    const std::less<const Byte*> before;
    return !before(in, out + size) || !before(out, in + size);
}

bool tags_equal(const Block& expected, const Gcm::Tag& received) noexcept {
    unsigned difference = 0;
    for (std::size_t i = 0; i < expected.size(); ++i)
        difference |= expected[i] ^ received[i];
    // Require the complete reduction before using the authentication result.
    return value_barrier(difference) == 0;
}

void xor_bytes(Byte* out, const Byte* in, const Byte* stream, std::size_t size) noexcept {
    std::size_t i = 0;
    for (; i + 8 <= size; i += 8) {
        std::uint64_t a, b;
        std::memcpy(&a, in + i, 8);
        std::memcpy(&b, stream + i, 8);
        a ^= b;
        std::memcpy(out + i, &a, 8);
    }
    for (; i < size; ++i)
        out[i] = in[i] ^ stream[i];
}

// CTR from counter 2. A tag_mask that is not null receives E(J0), from a
// spare lane of the last batch when that does not add a batch.
void ctr(const GcmState& state, const Iv96& nonce, const Byte* in, Byte* out, std::size_t size,
         Block* tag_mask) noexcept {
    const auto& engine = state.engine;
    const auto* keys = state.keys.data();
    std::uint32_t counter = 2;
    auto blocks = (size + 15) / 16;
    if (const auto* plan = engine.plan) {
        // Batches as wide as the fast open path use its per-nonce context,
        // such as round keys in another layout. It and the prefix are
        // prepared on first use, once per call instead of in every batch.
        const auto* path = engine.fast_open;
        KeystreamContext context;
        bool context_ready = false, prefix_ready = false;
        Block prefix{};
        unsigned period = 0;
        for (const auto& batch : engine.batches)
            period = std::max(period, batch.width);
        const auto run = [&](const CtrBatch& batch, std::uint32_t first, Byte* to,
                             const Byte* from) {
            if (path && batch.width == path->width) {
                if (!context_ready)
                    path->setup(keys, nonce, context);
                context_ready = true;
                path->run(context, first, to, from);
                return;
            }
            if (batch.uses_prefix && engine.prefix && !prefix_ready) {
                prefix = engine.prefix(keys, nonce);
                prefix_ready = true;
            }
            batch.run(keys, nonce, prefix, first, to, from);
        };
        const auto& widest = engine.batches[plan->widest];
        const auto next_batch = [&](std::size_t run_blocks) -> const CtrBatch* {
            const auto choice = run_blocks >= plan->limit ? plan->widest : plan->next[run_blocks];
            return choice == CtrPlan::single_blocks ? nullptr : &engine.batches[choice];
        };
        // Start at J0 when that costs less than a separate block, for
        // example when it fills a spare lane. Longer runs share the plan of
        // their last two widest batches. Opening computes J0 separately to
        // keep rejection fast.
        const auto tail = blocks >= plan->limit ? blocks % widest.width + widest.width : blocks;
        bool include_tag = tag_mask && plan->tag[tail];
        std::array<Byte, 16 * max_batch_width> stream;
        while (blocks) {
            const auto* next = next_batch(blocks + include_tag);
            if (!next)
                break;
            const auto& batch = *next;
            const unsigned skip = include_tag ? 16 : 0;
            const auto chunk = std::min(size, 16 * std::size_t(batch.width) - skip);
            if (chunk == 16 * std::size_t(batch.width)) {
                run(batch, counter, out, in);
            } else {
                run(batch, counter - include_tag, stream.data(), nullptr);
                if (include_tag) {
                    std::copy_n(stream.data(), 16, tag_mask->data());
                    include_tag = false;
                    tag_mask = nullptr;
                }
                for (std::size_t i = 0; i < chunk; ++i)
                    out[i] = in[i] ^ stream[skip + i];
            }
            size -= chunk;
            if (!size)
                break;
            counter += static_cast<std::uint32_t>(chunk / 16);
            in += chunk;
            out += chunk;
            blocks -= chunk / 16;
        }
        if (context_ready)
            secure_zero(&context, sizeof(context));
        secure_zero(stream.data(), 16 * std::size_t(period));
    }
    if (tag_mask)
        *tag_mask = engine.block(keys, counter_block(nonce, 1));
    while (size) {
        const auto stream = engine.block(keys, counter_block(nonce, counter++));
        const auto chunk = std::min(size, stream.size());
        for (std::size_t i = 0; i < chunk; ++i)
            out[i] = in[i] ^ stream[i];
        in += chunk;
        out += chunk;
        size -= chunk;
    }
}

// GHASH of the padded AAD and data and the lengths block. Every call ends
// with a reduction, so short packets are copied into one buffer and hashed
// in one call, and longer ones hash the last partial block of the data with
// the lengths block.
constexpr std::size_t single_pass_bytes = 160;

Block authenticate(const GcmState& state, std::span<const Byte> aad, const Byte* data,
                   std::size_t size) noexcept {
    Block value{};
    Block lengths;
    encode_length(lengths.data(), std::uint64_t(aad.size()) * 8);
    encode_length(lengths.data() + 8, std::uint64_t(size) * 8);
    const auto padded_size = [](std::size_t length) { return (length + 15) / 16 * 16; };
    if (aad.size() <= single_pass_bytes && size <= single_pass_bytes - aad.size()) {
        alignas(16) std::array<Byte, single_pass_bytes + 32> buffer;
        const auto data_offset = padded_size(aad.size());
        const auto end = data_offset + padded_size(size);
        // Clear the partial blocks before filling them.
        if (data_offset)
            std::memset(buffer.data() + data_offset - 16, 0, 16);
        if (end != data_offset)
            std::memset(buffer.data() + end - 16, 0, 16);
        if (!aad.empty())
            std::memcpy(buffer.data(), aad.data(), aad.size());
        if (size)
            std::memcpy(buffer.data() + data_offset, data, size);
        std::memcpy(buffer.data() + end, lengths.data(), 16);
        state.ghash(value, state.powers.data(), buffer.data(), end / 16 + 1);
        // The data may be plaintext of a forged packet.
        secure_zero(buffer.data() + data_offset, padded_size(size));
        return value;
    }
    if (aad.size() >= 16)
        state.ghash(value, state.powers.data(), aad.data(), aad.size() / 16);
    std::array<Block, 2> last{};
    if (const auto tail = aad.size() % 16) {
        std::memcpy(last[0].data(), aad.data() + aad.size() - tail, tail);
        state.ghash(value, state.powers.data(), last[0].data(), 1);
        last[0] = Block{};
    }
    if (size >= 16)
        state.ghash(value, state.powers.data(), data, size / 16);
    const auto tail = size % 16;
    if (tail)
        std::memcpy(last[0].data(), data + size - tail, tail);
    last[tail ? 1 : 0] = lengths;
    state.ghash(value, state.powers.data(), last[0].data(), tail ? 2 : 1);
    return value;
}

// Opens with the engine's FastOpen path, or returns nothing if it does not
// apply. The default build takes E(J0) and the first width - 1 payload
// keystream blocks from one batch, which speeds up valid packets and adds
// work to rejection. MKV_GCM_FAST_REJECT verifies with a separate E(J0) and
// generates no payload keystream before authentication succeeds.
std::optional<bool> fast_open(const GcmState& state, const Iv96& nonce, std::span<const Byte> aad,
                              const Byte* ciphertext, Byte* plaintext, std::size_t size,
                              const Gcm::Tag& tag) noexcept {
    const auto* path = state.engine.fast_open;
    if (!path || size < 16 * std::size_t(path->width / 2))
        return std::nullopt;
    const auto* keys = state.keys.data();
    const auto hash = authenticate(state, aad, ciphertext, size);
#ifdef MKV_GCM_FAST_REJECT
    // A forged packet costs only GHASH and one block in this build.
    if (!tags_equal(xor_block(hash, state.engine.block(keys, counter_block(nonce, 1))), tag))
        return false;
#endif
    KeystreamContext context;
    path->setup(keys, nonce, context);
    const std::size_t batch_bytes = 16 * std::size_t(path->width);
    alignas(64) std::array<Byte, 16 * max_batch_width> stream;
#ifdef MKV_GCM_FAST_REJECT
    constexpr bool good = true;
    const std::size_t first = 0;
    std::uint32_t counter = 2;
#else
    path->run(context, 1, stream.data(), nullptr);
    Block mask;
    std::copy_n(stream.data(), 16, mask.data());
    const bool good = tags_equal(xor_block(hash, mask), tag);
    const std::size_t first = batch_bytes - 16;
    std::uint32_t counter = 1 + path->width;
#endif
    if (good) {
        auto chunk = std::min(size, first);
        if (first != 0)
            xor_bytes(plaintext, ciphertext, stream.data() + 16, chunk);
        for (size -= chunk; size >= batch_bytes; size -= batch_bytes, counter += path->width) {
            ciphertext += chunk;
            plaintext += chunk;
            chunk = batch_bytes;
            path->run(context, counter, plaintext, ciphertext);
        }
        ciphertext += chunk;
        plaintext += chunk;
        if (size > 16 * std::size_t(path->batch_tail_blocks)) {
            path->run(context, counter, stream.data(), nullptr);
            xor_bytes(plaintext, ciphertext, stream.data(), size);
        } else {
            for (; size; counter++) {
                const auto block = state.engine.block(keys, counter_block(nonce, counter));
                chunk = std::min(size, block.size());
                xor_bytes(plaintext, ciphertext, block.data(), chunk);
                ciphertext += chunk;
                plaintext += chunk;
                size -= chunk;
            }
        }
    }
    secure_zero(&context, sizeof(context));
    secure_zero(stream.data(), batch_bytes);
    return good;
}

} // namespace

#ifndef MKV_GCM_FAST_REJECT
// Opens packets too short for the fast open path with E(J0) from the same
// batches as the payload keystream, which is computed into a buffer and
// used only after the tag verifies. Like fast open in the default build,
// this speeds up valid packets and adds keystream work to rejection; the
// fast-reject build keeps the separate E(J0) block.
constexpr std::size_t short_open_bytes = 512;

std::optional<bool> short_open(const GcmState& state, const Iv96& nonce, std::span<const Byte> aad,
                               const Byte* ciphertext, Byte* plaintext, std::size_t size,
                               const Gcm::Tag& tag) noexcept {
    if (!state.engine.plan || size == 0 || size > short_open_bytes)
        return std::nullopt;
    static constexpr std::array<Byte, short_open_bytes> zero{};
    alignas(64) std::array<Byte, short_open_bytes> stream;
    Block mask;
    ctr(state, nonce, zero.data(), stream.data(), size, &mask);
    const bool good = tags_equal(xor_block(authenticate(state, aad, ciphertext, size), mask), tag);
    if (good)
        xor_bytes(plaintext, ciphertext, stream.data(), size);
    secure_zero(stream.data(), size);
    secure_zero(mask.data(), mask.size());
    return good;
}
#endif

void gcm_initialize(GcmState& state, const Key256& key, backend::Cipher cipher,
                    backend::Ghash ghash) noexcept {
    state = GcmState{};
    state.cipher = cipher;
    state.ghash_backend = ghash;
    if (cipher == backend::Cipher::portable) {
        expand(key, state.keys.data(), portable_twice);
        state.engine.block = portable_block;
    } else {
        arch::setup_cipher(state, key);
    }
    gcm_setup_ghash(state);
}

bool gcm_lengths_valid(std::uint64_t aad_size, std::uint64_t size) noexcept {
    constexpr std::uint64_t max_payload = (std::uint64_t{0xffffffff} - 1) * 16;
    constexpr std::uint64_t max_aad = std::numeric_limits<std::uint64_t>::max() / 8;
    return size <= max_payload && aad_size <= max_aad;
}

void gcm_setup_ghash(GcmState& state) noexcept {
    state.powers = {};
    state.powers[0] = state.engine.block(state.keys.data(), Block{});
    state.ghash = portable_ghash;
    if (state.ghash_backend != backend::Ghash::portable)
        arch::setup_ghash(state);
}

std::optional<Gcm::Tag> gcm_seal(const GcmState& state, const Iv96& nonce,
                                 std::span<const Byte> plaintext, std::span<Byte> ciphertext,
                                 std::span<const Byte> aad) noexcept {
    const auto size = plaintext.size();
    if (ciphertext.size() != size || !gcm_lengths_valid(aad.size(), size) ||
        !same_or_disjoint(plaintext.data(), ciphertext.data(), size))
        return std::nullopt;
    Block mask;
    ctr(state, nonce, plaintext.data(), ciphertext.data(), size, &mask);
    return xor_block(authenticate(state, aad, ciphertext.data(), size), mask);
}

namespace {

// Packets of up to two batches of blocks, with the tag mask, share lane
// batches. Larger ones lose more to the separate keystream pass than they
// gain from a shared last batch: 1,400-byte packets sealed 7% slower in
// shared AVX2 batches on Zen 3+, while 512-byte packets sealed 5% faster
// and 256-byte packets 15% faster on a Cortex-A76.
bool fits_lanes(const LaneBatch* lanes, std::size_t size) noexcept {
    return lanes && (size + 15) / 16 + 1 <= 2 * std::size_t(lanes->width);
}

// Collects keystream blocks of several nonces into the engine's lane
// batches. When a batch is computed, handler(request, block, keystream)
// runs for each of its blocks in the order they were added.
template <class Request, class Handler> class LanePacker {
  public:
    LanePacker(const GcmState& state, Handler& handler) noexcept
        : lanes_(*state.engine.lanes), handler_(handler) {
        lanes_.setup(state.keys.data(), context_);
    }

    LanePacker(const LanePacker&) = delete;
    LanePacker& operator=(const LanePacker&) = delete;

    ~LanePacker() {
        secure_zero(&context_, sizeof(context_));
        secure_zero(prefixes_.data(), sizeof(prefixes_));
        secure_zero(stream_.data(), sizeof(stream_));
    }

    void add(Request& request, const Block& prefix, std::uint32_t block) noexcept {
        if (used_ == lanes_.width)
            flush();
        prefixes_[used_] = prefix;
        // Block 0 is the tag mask E(J0) at counter 1; payload block b uses
        // counter 1 + b.
        counters_[used_] = 1 + block;
        owners_[used_] = {&request, block};
        ++used_;
    }

    void flush() noexcept {
        if (!used_)
            return;
        // Unused lanes repeat lane 0.
        for (unsigned i = used_; i < lanes_.width; ++i) {
            prefixes_[i] = prefixes_[0];
            counters_[i] = counters_[0];
        }
        lanes_.run(context_, prefixes_.data(), counters_.data(), stream_.data());
        for (unsigned i = 0; i < used_; ++i)
            handler_(*owners_[i].request, owners_[i].block, stream_.data() + 16 * i);
        used_ = 0;
    }

  private:
    struct Owner {
        Request* request;
        std::uint32_t block;
    };

    const LaneBatch& lanes_;
    Handler& handler_;
    KeystreamContext context_;
    alignas(64) std::array<Block, max_batch_width> prefixes_;
    std::array<std::uint32_t, max_batch_width> counters_;
    std::array<Owner, max_batch_width> owners_;
    alignas(64) std::array<Byte, 16 * max_batch_width> stream_;
    unsigned used_ = 0;
};

// The payload bytes of block b (from 1) of a packet of size bytes.
std::size_t block_offset(std::uint32_t block) noexcept { return 16 * std::size_t(block - 1); }

std::size_t block_size(std::size_t size, std::uint32_t block) noexcept {
    return std::min<std::size_t>(16, size - block_offset(block));
}

} // namespace

// Requests per chunk of gcm_seal_many and gcm_open_many, whose prefixes are
// computed together.
constexpr std::size_t many_chunk = 64;

// The prefixes of the shared requests of a chunk, several at a time when the
// engine can.
template <class Request>
void chunk_prefixes(const GcmState& state, std::span<Request> chunk, const bool* shared,
                    Block* prefixes) noexcept {
    const auto& engine = state.engine;
    std::array<Iv96, many_chunk> nonces;
    std::size_t count = 0;
    for (std::size_t k = 0; k < chunk.size(); ++k)
        if (shared[k])
            nonces[count++] = chunk[k].nonce;
    if (engine.prefixes) {
        engine.prefixes(state.keys.data(), nonces.data(), prefixes, count);
        return;
    }
    for (std::size_t k = 0; k < count; ++k)
        prefixes[k] = engine.prefix(state.keys.data(), nonces[k]);
}

std::size_t gcm_seal_many(const GcmState& state, std::span<Gcm::SealRequest> requests) noexcept {
    const auto* lanes = state.engine.lanes;
    // The tag field holds E(J0) until the ciphertext is complete.
    auto handler = [](Gcm::SealRequest& r, std::uint32_t block, const Byte* stream) {
        if (block == 0) {
            r.tag.emplace();
            std::copy_n(stream, 16, r.tag->data());
            return;
        }
        const auto offset = block_offset(block);
        xor_bytes(r.ciphertext.data() + offset, r.plaintext.data() + offset, stream,
                  block_size(r.plaintext.size(), block));
    };
    std::optional<LanePacker<Gcm::SealRequest, decltype(handler)>> packer;
    std::array<bool, many_chunk> shared;
    alignas(16) std::array<Block, many_chunk> prefixes;
    std::size_t sealed = 0;
    for (std::size_t start = 0; start < requests.size(); start += many_chunk) {
        const auto chunk = requests.subspan(start, std::min(many_chunk, requests.size() - start));
        bool any = false;
        for (std::size_t k = 0; k < chunk.size(); ++k) {
            auto& r = chunk[k];
            const auto size = r.plaintext.size();
            shared[k] = fits_lanes(lanes, size) && r.ciphertext.size() == size &&
                        gcm_lengths_valid(r.aad.size(), size) &&
                        same_or_disjoint(r.plaintext.data(), r.ciphertext.data(), size);
            any |= shared[k];
            if (!shared[k])
                r.tag = gcm_seal(state, r.nonce, r.plaintext, r.ciphertext, r.aad);
        }
        if (any) {
            if (!packer)
                packer.emplace(state, handler);
            chunk_prefixes(state, chunk, shared.data(), prefixes.data());
            for (std::size_t k = 0, p = 0; k < chunk.size(); ++k) {
                if (!shared[k])
                    continue;
                const auto blocks =
                    static_cast<std::uint32_t>((chunk[k].plaintext.size() + 15) / 16);
                for (std::uint32_t block = 0; block <= blocks; ++block)
                    packer->add(chunk[k], prefixes[p], block);
                ++p;
            }
            packer->flush();
            for (std::size_t k = 0; k < chunk.size(); ++k)
                if (shared[k])
                    chunk[k].tag =
                        xor_block(authenticate(state, chunk[k].aad, chunk[k].ciphertext.data(),
                                               chunk[k].plaintext.size()),
                                  *chunk[k].tag);
        }
        for (const auto& r : chunk)
            sealed += r.tag.has_value();
    }
    secure_zero(prefixes.data(), sizeof(prefixes));
    return sealed;
}

std::size_t gcm_open_many(const GcmState& state, std::span<Gcm::OpenRequest> requests) noexcept {
    const auto* lanes = state.engine.lanes;
    // First every tag mask, one lane per packet, and the verification; then
    // payload keystream for the authentic packets only. No plaintext is
    // written before its packet's tag is verified, and a forged packet costs
    // one lane.
    auto verify = [&state](Gcm::OpenRequest& r, std::uint32_t, const Byte* stream) {
        Block mask;
        std::copy_n(stream, 16, mask.data());
        r.authentic = tags_equal(
            xor_block(authenticate(state, r.aad, r.ciphertext.data(), r.ciphertext.size()), mask),
            r.tag);
    };
    auto decrypt = [](Gcm::OpenRequest& r, std::uint32_t block, const Byte* stream) {
        const auto offset = block_offset(block);
        xor_bytes(r.plaintext.data() + offset, r.ciphertext.data() + offset, stream,
                  block_size(r.ciphertext.size(), block));
    };
    std::optional<LanePacker<Gcm::OpenRequest, decltype(verify)>> masks;
    std::optional<LanePacker<Gcm::OpenRequest, decltype(decrypt)>> payload;
    std::array<bool, many_chunk> shared;
    alignas(16) std::array<Block, many_chunk> prefixes;
    std::size_t authentic = 0;
    for (std::size_t start = 0; start < requests.size(); start += many_chunk) {
        const auto chunk = requests.subspan(start, std::min(many_chunk, requests.size() - start));
        bool any = false;
        for (std::size_t k = 0; k < chunk.size(); ++k) {
            auto& r = chunk[k];
            const auto size = r.ciphertext.size();
            shared[k] = fits_lanes(lanes, size) && r.plaintext.size() == size &&
                        gcm_lengths_valid(r.aad.size(), size) &&
                        same_or_disjoint(r.ciphertext.data(), r.plaintext.data(), size);
            any |= shared[k];
            if (!shared[k])
                r.authentic = gcm_open(state, r.nonce, r.ciphertext, r.plaintext, r.tag, r.aad);
        }
        if (any) {
            if (!masks) {
                masks.emplace(state, verify);
                payload.emplace(state, decrypt);
            }
            chunk_prefixes(state, chunk, shared.data(), prefixes.data());
            for (std::size_t k = 0, p = 0; k < chunk.size(); ++k)
                if (shared[k])
                    masks->add(chunk[k], prefixes[p++], 0);
            masks->flush();
            for (std::size_t k = 0, p = 0; k < chunk.size(); ++k) {
                if (!shared[k])
                    continue;
                const auto& prefix = prefixes[p++];
                if (!chunk[k].authentic)
                    continue;
                const auto blocks =
                    static_cast<std::uint32_t>((chunk[k].ciphertext.size() + 15) / 16);
                for (std::uint32_t block = 1; block <= blocks; ++block)
                    payload->add(chunk[k], prefix, block);
            }
        }
        for (const auto& r : chunk)
            authentic += r.authentic;
    }
    if (payload)
        payload->flush();
    secure_zero(prefixes.data(), sizeof(prefixes));
    return authentic;
}

bool gcm_open(const GcmState& state, const Iv96& nonce, std::span<const Byte> ciphertext,
              std::span<Byte> plaintext, const Gcm::Tag& tag, std::span<const Byte> aad) noexcept {
    const auto size = ciphertext.size();
    if (plaintext.size() != size || !gcm_lengths_valid(aad.size(), size) ||
        !same_or_disjoint(ciphertext.data(), plaintext.data(), size))
        return false;
    if (const auto result =
            fast_open(state, nonce, aad, ciphertext.data(), plaintext.data(), size, tag))
        return *result;
#ifndef MKV_GCM_FAST_REJECT
    if (const auto result =
            short_open(state, nonce, aad, ciphertext.data(), plaintext.data(), size, tag))
        return *result;
#endif
    const auto expected = xor_block(authenticate(state, aad, ciphertext.data(), size),
                                    state.engine.block(state.keys.data(), counter_block(nonce, 1)));
    if (!tags_equal(expected, tag))
        return false;
    ctr(state, nonce, ciphertext.data(), plaintext.data(), size, nullptr);
    return true;
}

} // namespace detail

namespace {

const detail::GcmState& state_of(const std::byte* storage) noexcept {
    return *std::launder(reinterpret_cast<const detail::GcmState*>(storage));
}

} // namespace

Gcm::Gcm(const Key256& key) noexcept {
    static_assert(sizeof(detail::GcmState) <= storage_size);
    static_assert(alignof(detail::GcmState) <= alignof(Gcm));
    static_assert(std::is_trivially_copyable_v<detail::GcmState>);
    auto& state = *std::construct_at(reinterpret_cast<detail::GcmState*>(storage_));
    detail::gcm_initialize(state, key, detail::arch::best_cipher(), detail::arch::best_ghash());
}

std::optional<Gcm> Gcm::create(const Key256& key, backend::Cipher cipher,
                               backend::Ghash ghash) noexcept {
    if (cipher == backend::Cipher::automatic)
        cipher = detail::arch::best_cipher();
    if (ghash == backend::Ghash::automatic)
        ghash = detail::arch::best_ghash();
    if (!backend::available(cipher) || !backend::available(ghash))
        return std::nullopt;
    std::optional<Gcm> gcm;
    gcm.emplace(Passkey{});
    auto& state = *std::construct_at(reinterpret_cast<detail::GcmState*>(gcm->storage_));
    detail::gcm_initialize(state, key, cipher, ghash);
    return gcm;
}

Gcm::Gcm(const Gcm& other) noexcept { std::memcpy(storage_, other.storage_, storage_size); }

Gcm& Gcm::operator=(const Gcm& other) noexcept {
    if (this != &other)
        std::memcpy(storage_, other.storage_, storage_size);
    return *this;
}

Gcm::~Gcm() noexcept { detail::secure_zero(storage_, storage_size); }

backend::Cipher Gcm::cipher() const noexcept { return state_of(storage_).cipher; }

backend::Ghash Gcm::ghash() const noexcept { return state_of(storage_).ghash_backend; }

std::optional<Gcm::Tag> Gcm::seal(const Nonce& nonce, std::span<const Byte> plaintext,
                                  std::span<Byte> ciphertext,
                                  std::span<const Byte> aad) const noexcept {
    return detail::gcm_seal(state_of(storage_), nonce, plaintext, ciphertext, aad);
}

std::optional<Gcm::Tag> Gcm::seal_in_place(const Nonce& nonce, std::span<Byte> data,
                                           std::span<const Byte> aad) const noexcept {
    return seal(nonce, data, data, aad);
}

bool Gcm::open(const Nonce& nonce, std::span<const Byte> ciphertext, std::span<Byte> plaintext,
               const Tag& tag, std::span<const Byte> aad) const noexcept {
    return detail::gcm_open(state_of(storage_), nonce, ciphertext, plaintext, tag, aad);
}

bool Gcm::open_in_place(const Nonce& nonce, std::span<Byte> data, const Tag& tag,
                        std::span<const Byte> aad) const noexcept {
    return open(nonce, data, data, tag, aad);
}

std::size_t Gcm::seal_many(std::span<SealRequest> requests) const noexcept {
    return detail::gcm_seal_many(state_of(storage_), requests);
}

std::size_t Gcm::open_many(std::span<OpenRequest> requests) const noexcept {
    return detail::gcm_open_many(state_of(storage_), requests);
}

} // namespace mkv
