// SPDX-License-Identifier: MIT
#ifndef INCLUDED_ENGINE_CTR_HPP_Vd2kQs
#define INCLUDED_ENGINE_CTR_HPP_Vd2kQs
// CTR keystream over a CipherEngine, following the engine's plan.

#include "engine/engine.hpp"

#include <cstdint>
#include <span>

namespace mkv::detail {

// The first counter of ctr, as in GCM, the only mode so far: counter 1
// gives GCM's tag mask E(J0).
inline constexpr std::uint32_t ctr_first_counter = 2;

// out = in ^ keystream E(nonce || counter) from ctr_first_counter on; in
// holds out.size() bytes and is out itself or disjoint from it. If
// preceding is not null, it receives E(nonce || 1), from a spare lane of
// the last batch when that does not add a batch. (Six arguments keep the
// call in registers on x86-64.)
void ctr(const CipherState& cipher, const Iv96& nonce, std::span<Byte> out, const Byte* in,
         Block* preceding) noexcept;

} // namespace mkv::detail

#endif // INCLUDED_ENGINE_CTR_HPP_Vd2kQs
