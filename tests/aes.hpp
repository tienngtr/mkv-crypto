// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#ifndef INCLUDED_AES_HPP_k3VxP7
#define INCLUDED_AES_HPP_k3VxP7
// A small portable AES (FIPS 197) for testing the mode code with standard
// AES test vectors. It is not constant-time and is not part of the library.

#include <mkv/types.hpp>

#include <array>
#include <cstddef>
#include <span>

namespace mkv::test::aes {

// Round keys for AES-128, -192 or -256: 11, 13 or 15 blocks.
struct Schedule {
    std::array<Block, 15> keys{};
    unsigned rounds = 0;
};

// Expands a 16-, 24- or 32-byte key. Returns false for other sizes.
bool expand(std::span<const Byte> key, Schedule& schedule);
Block encrypt(const Schedule& schedule, Block block);
Block decrypt(const Schedule& schedule, Block block);

} // namespace mkv::test::aes

#endif // INCLUDED_AES_HPP_k3VxP7
