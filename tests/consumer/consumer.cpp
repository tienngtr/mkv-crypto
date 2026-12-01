// SPDX-License-Identifier: MIT
#include <mkv/gcm.hpp>
#include <mkv/gmac.hpp>

#include <array>

bool mkv_round_trip() {
    const mkv::Gcm gcm(mkv::Key256{});
    const mkv::Gcm::Nonce nonce{};
    auto buffer = std::array<mkv::Byte, 545>{};
    buffer.front() = 17;
    const auto original = buffer;
    const auto tag = gcm.seal_in_place(nonce, buffer);
    const mkv::Gmac gmac(mkv::Key256{});
    return tag && gcm.open_in_place(nonce, buffer, *tag) && buffer == original &&
           gmac.verify(nonce, buffer, gmac.compute(nonce, buffer));
}
