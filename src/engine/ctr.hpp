// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ENGINE_CTR_HPP_Vd2kQs
#define INCLUDED_ENGINE_CTR_HPP_Vd2kQs
// CTR keystream over a CipherEngine, following the engine's plan.

#include "common/compiler.hpp"
#include "engine/engine.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>

namespace mkv::detail {

// out = in ^ keystream E(nonce || counter) from first on, with the 32-bit
// counter wrapping; in holds out.size() bytes and is out itself or disjoint
// from it. If preceding is not null, it receives the block before the
// keystream, E(nonce || first - 1), such as GCM's tag mask, from a spare
// lane of the last batch when that does not add a batch.
//
// First is std::uint32_t, or a std::integral_constant for a fixed first
// counter such as GCM's, which takes no register: six register arguments
// keep the call free of stack arguments on x86-64. A runtime counter as a
// seventh argument cost GCM opens of 16 bytes 1% on Zen 3+, and passing it
// with the nonce in a struct built on the stack cost seals of 16 bytes 2%
// and opens of 256 bytes 2%. The lambdas are forced inline: Clang outlined
// the per-batch one, which cost 20 instructions per batch on AArch64.
template <class First>
inline void ctr(const CipherState& cipher, const Iv96& nonce, First first, std::span<Byte> out,
                const Byte* in, Block* preceding) noexcept {
    const auto& engine = cipher.engine;
    const auto* keys = cipher.keys.data();
    const std::uint32_t start = first;
    std::uint32_t counter = start;
    if (const auto* plan = engine.plan) {
        // Batches as wide as the wide batch take its wide keys. They and the
        // prefix are prepared on first use, once per call instead of in every
        // batch.
        const auto* path = engine.wide;
        WideContext context;
        bool wide_ready = false, prefix_ready = false;
        const auto prefix = [&]() MKV_INLINE_LAMBDA -> const Block& {
            if (!prefix_ready)
                context.prefix = engine.prefix ? engine.prefix(keys, nonce) : Block{};
            prefix_ready = true;
            return context.prefix;
        };
        const auto run = [&](const CtrBatch& batch, std::uint32_t first, Byte* to,
                             const Byte* from) MKV_INLINE_LAMBDA {
            if (path && batch.width == path->width) {
                if (!wide_ready)
                    path->wide_keys(keys, context.keys.data());
                wide_ready = true;
                path->run(context.keys.data(), prefix(), first, to, from);
                return;
            }
            static constexpr Block no_prefix{};
            batch.run(keys, nonce, batch.uses_prefix ? prefix() : no_prefix, first, to, from);
        };
        unsigned period = 0;
        for (const auto& batch : engine.batches)
            period = std::max(period, batch.width);
        const auto& widest = engine.batches[plan->widest];
        const auto next_batch = [&](std::size_t run_blocks) MKV_INLINE_LAMBDA -> const CtrBatch* {
            const auto choice = run_blocks >= plan->limit ? plan->widest : plan->next[run_blocks];
            return choice == CtrPlan::single_blocks ? nullptr : &engine.batches[choice];
        };
        // Start one block early when that costs less than a separate block,
        // for example when it fills a spare lane. Longer runs share the plan
        // of their last two widest batches.
        const auto blocks = (out.size() + 15) / 16;
        const auto tail = blocks >= plan->limit ? blocks % widest.width + widest.width : blocks;
        bool include_preceding = preceding && plan->preceding[tail];
        std::array<Byte, 16 * max_batch_width> stream;
        while (!out.empty()) {
            const auto* next = next_batch((out.size() + 15) / 16 + include_preceding);
            if (!next)
                break;
            const auto& batch = *next;
            const unsigned skip = include_preceding ? 16 : 0;
            const auto chunk = std::min(out.size(), 16 * std::size_t(batch.width) - skip);
            if (chunk == 16 * std::size_t(batch.width)) {
                run(batch, counter, out.data(), in);
            } else {
                run(batch, counter - include_preceding, stream.data(), nullptr);
                if (include_preceding) {
                    std::copy_n(stream.data(), 16, preceding->data());
                    include_preceding = false;
                    preceding = nullptr;
                }
                for (std::size_t i = 0; i < chunk; ++i)
                    out[i] = in[i] ^ stream[skip + i];
            }
            counter += static_cast<std::uint32_t>(chunk / 16);
            in += chunk;
            out = out.subspan(chunk);
        }
        if (wide_ready)
            secure_zero(&context, sizeof(context));
        secure_zero(stream.data(), 16 * std::size_t(period));
    }
    if (preceding)
        *preceding = engine.block(keys, counter_block(nonce, start - 1));
    while (!out.empty()) {
        const auto stream = engine.block(keys, counter_block(nonce, counter++));
        const auto chunk = std::min(out.size(), stream.size());
        for (std::size_t i = 0; i < chunk; ++i)
            out[i] = in[i] ^ stream[i];
        in += chunk;
        out = out.subspan(chunk);
    }
}

} // namespace mkv::detail

#endif // INCLUDED_ENGINE_CTR_HPP_Vd2kQs
