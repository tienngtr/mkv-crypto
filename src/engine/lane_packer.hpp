// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ENGINE_LANE_PACKER_HPP_c8Rv3N
#define INCLUDED_ENGINE_LANE_PACKER_HPP_c8Rv3N
// Packs keystream blocks of several nonces into an engine's lane batches:
// multi-buffer processing, which fills a batch from several short packets.

#include "common/compiler.hpp"
#include "engine/engine.hpp"

#include <array>
#include <cstdint>

namespace mkv::detail {

// Collects keystream blocks E(nonce || counter) of several nonces into the
// engine's lane batches. When a batch is computed, handler(request, counter,
// keystream) runs for each of its blocks in the order they were added.
template <class Request, class Handler> class LanePacker {
  public:
    LanePacker(const CipherState& cipher, Handler& handler) noexcept
        : lanes_(*cipher.engine.lanes), handler_(handler) {
        lanes_.wide_keys(cipher.keys.data(), wide_.data());
    }

    LanePacker(const LanePacker&) = delete;
    LanePacker& operator=(const LanePacker&) = delete;

    ~LanePacker() {
        secure_zero(wide_.data(), sizeof(wide_));
        secure_zero(prefixes_.data(), sizeof(prefixes_));
        secure_zero(stream_.data(), sizeof(stream_));
    }

    // Adds the blocks of counters first to last, at most 255 (see
    // LanesFunction). prefix is the engine's prefix of the request's nonce.
    // The lane count stays in a register: the byte stores would make the
    // compiler reload a member after each.
    void add(Request& request, const Block& prefix, std::uint32_t first,
             std::uint32_t last) noexcept {
        const auto width = lanes_.width;
        auto used = used_;
        for (auto counter = first; counter <= last; ++counter) {
            if (used == width) {
                used_ = used;
                flush();
                used = 0;
            }
            prefixes_[used] = prefix;
            counters_[used] = static_cast<Byte>(counter);
            owners_[used] = {&request, counter};
            ++used;
        }
        used_ = used;
    }

    void flush() noexcept {
        if (!used_)
            return;
        // Unused lanes repeat lane 0.
        for (unsigned i = used_; i < lanes_.width; ++i) {
            prefixes_[i] = prefixes_[0];
            counters_[i] = counters_[0];
        }
        lanes_.run(wide_.data(), prefixes_.data(), counters_.data(), stream_.data());
        for (unsigned i = 0; i < used_; ++i)
            handler_(*owners_[i].request, owners_[i].counter, stream_.data() + 16 * i);
        used_ = 0;
    }

  private:
    struct Owner {
        Request* request;
        std::uint32_t counter;
    };

    const LaneBatch& lanes_;
    Handler& handler_;
    alignas(64) WideKeys wide_;
    alignas(64) std::array<Block, max_batch_width> prefixes_;
    alignas(64) std::array<Byte, max_batch_width> counters_;
    std::array<Owner, max_batch_width> owners_;
    alignas(64) std::array<Byte, 16 * max_batch_width> stream_;
    unsigned used_ = 0;
};

} // namespace mkv::detail

#endif // INCLUDED_ENGINE_LANE_PACKER_HPP_c8Rv3N
