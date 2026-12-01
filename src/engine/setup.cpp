// SPDX-License-Identifier: MIT
#include "arch/dispatch.hpp"
#include "engine/engine.hpp"

namespace mkv::detail {

void setup_cipher(backend::Cipher cipher, const Key256& key, CipherState& state) noexcept {
    if (cipher == backend::Cipher::portable)
        setup_portable(key, state);
    else
        arch::setup_cipher(cipher, key, state);
}

void setup_block_cipher(backend::Cipher cipher, const Key256& key,
                        BlockCipherState& state) noexcept {
    setup_cipher(cipher, key, state.cipher);
    state.blocks =
        cipher == backend::Cipher::portable ? portable_blocks : arch::blocks_function(cipher);
    setup_portable_inverse(key, state.inverse);
}

} // namespace mkv::detail
