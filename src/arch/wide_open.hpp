// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ARCH_WIDE_OPEN_HPP_Hn3vQx
#define INCLUDED_ARCH_WIDE_OPEN_HPP_Hn3vQx
// FastOpen paths for the prefix_ctr kernels, which keep the round keys with
// each byte replicated to 32 bits and the per-nonce prefix in their context.
#include "arch/prefix_planes.hpp"
#include "gcm/state.hpp"

namespace mkv::detail {

struct WideContext {
    alignas(64) WideKey wide[wide_key_words];
    Block prefix;
};

static_assert(sizeof(WideContext) <= sizeof(KeystreamContext));
static_assert(alignof(WideContext) <= alignof(KeystreamContext));

using WideKeysFunction = void (*)(const Block*, WideKey*) noexcept;
using WideCtrFunction = void (*)(const WideKey*, const Block&, std::uint32_t, Byte*,
                                 const Byte*) noexcept;

template <WideKeysFunction Keys, PrefixFunction Prefix>
void wide_setup(const Block* keys, const Iv96& nonce, KeystreamContext& context) noexcept {
    auto& wide = *reinterpret_cast<WideContext*>(context.bytes.data());
    Keys(keys, wide.wide);
    wide.prefix = Prefix(keys, nonce);
}

template <WideCtrFunction Run>
void wide_run(const KeystreamContext& context, std::uint32_t counter, Byte* out,
              const Byte* in) noexcept {
    const auto& wide = *reinterpret_cast<const WideContext*>(context.bytes.data());
    Run(wide.wide, wide.prefix, counter, out, in);
}

using LanesFunction = void (*)(const WideKey*, const Block*, const std::uint32_t*, Byte*) noexcept;

template <WideKeysFunction Keys>
void lanes_setup(const Block* keys, KeystreamContext& context) noexcept {
    Keys(keys, reinterpret_cast<WideContext*>(context.bytes.data())->wide);
}

template <LanesFunction Run>
void lanes_run(const KeystreamContext& context, const Block* prefixes,
               const std::uint32_t* counters, Byte* out) noexcept {
    Run(reinterpret_cast<const WideContext*>(context.bytes.data())->wide, prefixes, counters, out);
}

template <unsigned Width, WideKeysFunction Keys, LanesFunction Run>
inline constexpr LaneBatch wide_lanes{Width, lanes_setup<Keys>, lanes_run<Run>};

// Final runs longer than tail blocks use one more batch rather than single
// blocks; see FastOpen.
template <unsigned Width, unsigned Tail, WideKeysFunction Keys, PrefixFunction Prefix,
          WideCtrFunction Run>
inline constexpr FastOpen wide_open{Width, Tail, wide_setup<Keys, Prefix>, wide_run<Run>};

} // namespace mkv::detail

#endif // INCLUDED_ARCH_WIDE_OPEN_HPP_Hn3vQx
