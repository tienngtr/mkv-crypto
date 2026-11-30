// SPDX-License-Identifier: MIT
// The engine of the portable cipher, which every build has: single blocks
// and a two-block CTR batch.

#include "common/bytes.hpp"
#include "common/compiler.hpp"
#include "engine/engine.hpp"

#include <cstring>

namespace mkv::detail {
namespace {

void portable_ctr2(const Block* keys, const Iv96& nonce, const Block&, std::uint32_t counter,
                   Byte* out, const Byte* in) noexcept {
    const Block counters[2] = {counter_block(nonce, counter), counter_block(nonce, counter + 1)};
    Block stream[2];
    portable_pair(keys, counters, stream);
    if (in)
        xor_bytes(out, in, stream[0].data(), 32);
    else
        std::memcpy(out, stream, 32);
    secure_zero(stream, sizeof(stream));
}

// Relative costs: a pair takes 1.55 to 1.6 times a single block with GCC
// and Clang on a SiFive U74 and with GCC on Zen 3+, 1.75 with Clang there.
constexpr CtrBatches portable_batches{
    {{.run = portable_ctr2, .width = 2, .cost = 160, .uses_prefix = false}}
};

constexpr auto portable_plan = make_ctr_plan(portable_batches, 100);

} // namespace

void setup_portable(const Key256& key, CipherState& state) noexcept {
    expand(key, state.keys, portable_twice);
    portable_prepare(state.keys);
    state.engine = {
        .block = portable_block,
        .batches = portable_batches,
        .plan = &portable_plan,
    };
}

} // namespace mkv::detail
