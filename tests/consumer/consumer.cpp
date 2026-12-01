// SPDX-License-Identifier: MIT
#include <mkv/gcm.hpp>
#include <mkv/gmac.hpp>
#include <mkv/raw/ctr.hpp>
#include <mkv/raw/ecb.hpp>

#include <array>
#include <span>

bool mkv_round_trip() {
    const mkv::Gcm gcm(mkv::Key256{});
    const mkv::Gcm::Nonce nonce{};
    auto buffer = std::array<mkv::Byte, 545>{};
    buffer.front() = 17;
    const auto original = buffer;
    const auto tag = gcm.seal_in_place(nonce, buffer);
    const mkv::Gmac gmac(mkv::Key256{});
    const mkv::raw::Ctr ctr(mkv::Key256{});
    const mkv::raw::Ecb ecb(mkv::Key256{});
    return tag && gcm.open_in_place(nonce, buffer, *tag) && buffer == original &&
           gmac.verify(nonce, buffer, gmac.compute(nonce, buffer)) &&
           ctr.apply_keystream_in_place(nonce, 0, buffer) &&
           ctr.apply_keystream_in_place(nonce, 0, buffer) && buffer == original &&
           ecb.encrypt_in_place(std::span(buffer).first(544)) &&
           ecb.decrypt_in_place(std::span(buffer).first(544)) && buffer == original;
}
