// SPDX-License-Identifier: MIT
#include "engine/ctr.hpp"

#include "common/bytes.hpp"
#include "common/compiler.hpp"

#include <algorithm>
#include <array>

namespace mkv::detail {

void ctr(const CipherState& cipher, const Iv96& nonce, std::span<Byte> out, const Byte* in,
         Block* preceding) noexcept {
    const auto& engine = cipher.engine;
    const auto* keys = cipher.keys.data();
    std::uint32_t counter = ctr_first_counter;
    if (const auto* plan = engine.plan) {
        // Batches as wide as the fast open path take its wide keys. They and
        // the prefix are prepared on first use, once per call instead of in
        // every batch.
        const auto* path = engine.fast_open;
        WideContext context;
        bool wide_ready = false, prefix_ready = false;
        const auto prefix = [&]() -> const Block& {
            if (!prefix_ready)
                context.prefix = engine.prefix ? engine.prefix(keys, nonce) : Block{};
            prefix_ready = true;
            return context.prefix;
        };
        const auto run = [&](const CtrBatch& batch, std::uint32_t first, Byte* to,
                             const Byte* from) {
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
        const auto next_batch = [&](std::size_t run_blocks) -> const CtrBatch* {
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
                xor_bytes(out.first(chunk), in, stream.data() + skip);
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
        *preceding = engine.block(keys, counter_block(nonce, ctr_first_counter - 1));
    while (!out.empty()) {
        const auto stream = engine.block(keys, counter_block(nonce, counter++));
        const auto chunk = std::min(out.size(), stream.size());
        xor_bytes(out.first(chunk), in, stream.data());
        in += chunk;
        out = out.subspan(chunk);
    }
}

} // namespace mkv::detail
