// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_COMMON_STORAGE_HPP_Whsmbc
#define INCLUDED_COMMON_STORAGE_HPP_Whsmbc
// The internal key context of a public mode class, kept in the class's
// fixed opaque storage so that its layout does not depend on internals.

#include <cstddef>
#include <memory>
#include <new>
#include <type_traits>

namespace mkv::detail {

// The alignment of every public class's storage.
inline constexpr std::size_t storage_alignment = 64;

// Starts the lifetime of a value-initialized State in storage. Copies of the
// public class copy the bytes, so State must be trivially copyable.
template <class State, std::size_t Size> State& new_state(std::byte (&storage)[Size]) noexcept {
    static_assert(sizeof(State) <= Size);
    static_assert(alignof(State) <= storage_alignment);
    static_assert(std::is_trivially_copyable_v<State>);
    return *std::construct_at(reinterpret_cast<State*>(storage));
}

template <class State, std::size_t Size>
const State& state_of(const std::byte (&storage)[Size]) noexcept {
    return *std::launder(reinterpret_cast<const State*>(storage));
}

} // namespace mkv::detail

#endif // INCLUDED_COMMON_STORAGE_HPP_Whsmbc
