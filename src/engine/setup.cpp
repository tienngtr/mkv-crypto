// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include "arch/dispatch.hpp"
#include "engine/engine.hpp"

namespace mkv::detail {

void setup_cipher(backend::Cipher cipher, std::span<const Byte, 32> key,
                  CipherState& state) noexcept {
    if (cipher == backend::Cipher::portable)
        setup_portable(key, state);
    else
        arch::setup_cipher(cipher, key, state);
}

BlocksFunction block_batch_function(backend::Cipher cipher) noexcept {
    return cipher == backend::Cipher::portable ? portable_blocks
                                               : arch::block_batches(cipher).encrypt;
}

void setup_block_cipher(backend::Cipher cipher, std::span<const Byte, 32> key,
                        BlockCipherState& state) noexcept {
    setup_cipher(cipher, key, state.cipher);
    if (cipher == backend::Cipher::portable) {
        state.blocks = portable_blocks;
        setup_portable_inverse(key, state.inverse);
        return;
    }
    const auto batches = arch::block_batches(cipher);
    state.blocks = batches.encrypt;
    state.inverse.blocks = batches.decrypt;
}

} // namespace mkv::detail
