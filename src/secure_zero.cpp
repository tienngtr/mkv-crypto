// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The public wipe function, over the one the library uses internally.

#include "common/compiler.hpp"

#include <mkv/secure_zero.hpp>

namespace mkv {

void secure_zero(std::span<Byte> data) noexcept { detail::secure_zero(data.data(), data.size()); }

} // namespace mkv
