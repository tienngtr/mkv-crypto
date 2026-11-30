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

constexpr unsigned max_batch_width = 64;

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

const CtrBatch& batch_for(const CipherEngine& engine, std::size_t blocks) noexcept {
    const auto& batches = engine.batches;
    if (batches[2].run && blocks > batches[1].width)
        return batches[2];
    if (batches[1].run && blocks > batches[0].width)
        return batches[1];
    return batches[0];
}

// CTR from counter 2. A tag_mask that is not null receives E(J0), from a
// spare lane of the last batch when that does not add a batch.
void ctr(const GcmState& state, const Iv96& nonce, const Byte* in, Byte* out, std::size_t size,
         Block* tag_mask) noexcept {
    const auto& engine = state.engine;
    const auto* keys = state.keys.data();
    std::uint32_t counter = 2;
    auto blocks = (size + 15) / 16;
    if (engine.batches[0].run && blocks >= engine.min_batch_blocks) {
        // Batches as wide as the fast open path use its per-nonce context,
        // such as round keys in another layout, prepared once here instead
        // of in every batch.
        const auto* path = engine.fast_open;
        KeystreamContext context;
        if (path)
            path->setup(keys, nonce, context);
        unsigned period = 0;
        bool other_batches = false;
        for (const auto& batch : engine.batches) {
            period = std::max(period, batch.width);
            other_batches |= batch.run && (!path || batch.width != path->width);
        }
        const auto prefix = engine.prefix && other_batches ? engine.prefix(keys, nonce) : Block{};
        const auto run = [&](const CtrBatch& batch, std::uint32_t first, Byte* to,
                             const Byte* from) {
            if (path && batch.width == path->width)
                path->run(context, first, to, from);
            else
                batch.run(keys, nonce, prefix, first, to, from);
        };
        // Start at J0 when a spare lane lets sealing use the same number of
        // batches. Opening computes J0 separately to keep rejection fast.
        const auto tail = blocks % period;
        bool include_tag =
            tag_mask && tail >= engine.min_batch_blocks && tail < batch_for(engine, tail).width;
        std::array<Byte, 16 * max_batch_width> stream;
        while (blocks >= engine.min_batch_blocks) {
            const auto& batch = batch_for(engine, blocks);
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
        if (path)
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

Block authenticate(const GcmState& state, std::span<const Byte> aad, const Byte* data,
                   std::size_t size) noexcept {
    Block value{};
    auto padded = [&](const Byte* bytes, std::size_t length) {
        if (length >= 16)
            state.ghash(value, state.powers.data(), bytes, length / 16);
        if (auto tail = length % 16) {
            Block last{};
            std::memcpy(last.data(), bytes + length - tail, tail);
            state.ghash(value, state.powers.data(), last.data(), 1);
        }
    };
    padded(aad.data(), aad.size());
    padded(data, size);
    Block lengths;
    encode_length(lengths.data(), std::uint64_t(aad.size()) * 8);
    encode_length(lengths.data() + 8, std::uint64_t(size) * 8);
    state.ghash(value, state.powers.data(), lengths.data(), 1);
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

void gcm_seal_many(const GcmState& state, std::span<SealJob> jobs) noexcept {
    const auto& engine = state.engine;
    const auto* lanes = engine.lanes;
    const auto* keys = state.keys.data();
    // Packets of up to two batches of blocks, with the tag mask, share
    // batches. Larger ones lose more to the separate keystream pass than
    // they gain from a shared last batch: 1,400-byte packets sealed 7%
    // slower in shared AVX2 batches on Zen 3+, while 512-byte packets sealed
    // 5% faster and 256-byte packets 15% faster on a Cortex-A76.
    const auto packed = [lanes](const SealJob& job) {
        const auto size = job.plaintext.size();
        return lanes && job.ciphertext.size() == size && gcm_lengths_valid(job.aad.size(), size) &&
               same_or_disjoint(job.plaintext.data(), job.ciphertext.data(), size) &&
               (size + 15) / 16 + 1 <= 2 * lanes->width;
    };
    bool any = false;
    for (auto& job : jobs) {
        if (packed(job))
            any = true;
        else
            job.tag = gcm_seal(state, job.nonce, job.plaintext, job.ciphertext, job.aad);
    }
    if (!any)
        return;
    KeystreamContext context;
    lanes->setup(keys, context);
    alignas(64) std::array<Block, max_batch_width> prefixes;
    std::array<std::uint32_t, max_batch_width> counters;
    struct Owner {
        SealJob* job;
        std::uint32_t block;
    };
    std::array<Owner, max_batch_width> owners;
    alignas(64) std::array<Byte, 16 * max_batch_width> stream;
    unsigned used = 0;
    // Lane 0 of each job holds the tag mask E(J0) and lane b its payload
    // block b; unused lanes repeat lane 0.
    const auto flush = [&] {
        for (unsigned i = used; i < lanes->width; ++i) {
            prefixes[i] = prefixes[0];
            counters[i] = counters[0];
        }
        lanes->run(context, prefixes.data(), counters.data(), stream.data());
        for (unsigned i = 0; i < used; ++i) {
            auto& job = *owners[i].job;
            const auto* key_stream = stream.data() + 16 * i;
            if (owners[i].block == 0) {
                job.tag.emplace();
                std::copy_n(key_stream, 16, job.tag->data());
                continue;
            }
            const std::size_t offset = 16 * std::size_t(owners[i].block - 1);
            xor_bytes(job.ciphertext.data() + offset, job.plaintext.data() + offset, key_stream,
                      std::min<std::size_t>(16, job.plaintext.size() - offset));
        }
        used = 0;
    };
    for (auto& job : jobs) {
        if (!packed(job))
            continue;
        const auto prefix = engine.prefix(keys, job.nonce);
        const auto blocks = static_cast<std::uint32_t>((job.plaintext.size() + 15) / 16);
        for (std::uint32_t block = 0; block <= blocks; ++block) {
            if (used == lanes->width)
                flush();
            prefixes[used] = prefix;
            counters[used] = 1 + block;
            owners[used] = {&job, block};
            ++used;
        }
    }
    if (used)
        flush();
    for (auto& job : jobs)
        if (packed(job))
            job.tag =
                xor_block(authenticate(state, job.aad, job.ciphertext.data(), job.plaintext.size()),
                          *job.tag);
    secure_zero(&context, sizeof(context));
    secure_zero(prefixes.data(), sizeof(prefixes));
    secure_zero(stream.data(), sizeof(stream));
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
} // namespace mkv
