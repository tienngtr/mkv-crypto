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

} // namespace mkv::detail
