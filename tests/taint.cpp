// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>

#include <valgrind/memcheck.h>

#include <cstdio>
#include <vector>

int main() {
    for (auto cipher : mkv::backend::ciphers())
        for (auto ghash : mkv::backend::ghashes()) {
            if (!mkv::backend::available(cipher) || !mkv::backend::available(ghash))
                continue;
            std::fprintf(stderr, "Checking %.*s + %.*s\n", int(mkv::backend::name(cipher).size()),
                         mkv::backend::name(cipher).data(), int(mkv::backend::name(ghash).size()),
                         mkv::backend::name(ghash).data());
            mkv::Key256 key{};
            mkv::Gcm::Nonce nonce{};
            std::vector<mkv::Byte> in(1059, 19), out(in.size()), aad(23, 29);
            VALGRIND_MAKE_MEM_UNDEFINED(key.data(), key.size());
            VALGRIND_MAKE_MEM_UNDEFINED(in.data(), in.size());
            VALGRIND_MAKE_MEM_UNDEFINED(aad.data(), aad.size());
            const auto gcm = mkv::Gcm::create(key, cipher, ghash);
            if (!gcm || !gcm->seal(nonce, in, out, aad))
                return 1;
            // A short packet, sealed with the small-run kernels.
            if (!gcm->seal(nonce, std::span(in).first(40), std::span(out).first(40), aad))
                return 1;
            // Short packets sharing lane batches, with secret plaintext.
            std::vector<mkv::Gcm::SealRequest> requests;
            for (std::size_t offset = 0, k = 0; offset + 100 <= in.size(); offset += 100, ++k) {
                auto packet_nonce = nonce;
                packet_nonce[11] = static_cast<mkv::Byte>(k);
                requests.push_back(
                    {packet_nonce, std::span(in).subspan(offset, 100 - k),
                     std::span(out).subspan(offset, 100 - k), aad});
            }
            if (gcm->seal_many(requests) != requests.size())
                return 1;
            VALGRIND_MAKE_MEM_DEFINED(in.data(), in.size());
            VALGRIND_MAKE_MEM_DEFINED(out.data(), out.size());
            VALGRIND_MAKE_MEM_DEFINED(aad.data(), aad.size());
        }
}
