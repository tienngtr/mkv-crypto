// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_MKV_SECURE_ZERO_HPP_q7Lm2D
#define INCLUDED_MKV_SECURE_ZERO_HPP_q7Lm2D

#include <mkv/types.hpp>

#include <span>

namespace mkv {

// Overwrites data with zeros in a way the compiler does not remove as a dead
// store, for erasing keys and plaintext the caller no longer needs. The
// library already wipes its own copies: key contexts in their destructors
// and temporary buffers before returning.
void secure_zero(std::span<Byte> data) noexcept;

} // namespace mkv

#endif // INCLUDED_MKV_SECURE_ZERO_HPP_q7Lm2D
