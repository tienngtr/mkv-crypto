// SPDX-License-Identifier: MIT
#include <cstdio>
#include <mkv/backend.hpp>
#include <mkv/gcm.hpp>
#include <valgrind/memcheck.h>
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
            VALGRIND_MAKE_MEM_DEFINED(in.data(), in.size());
            VALGRIND_MAKE_MEM_DEFINED(out.data(), out.size());
            VALGRIND_MAKE_MEM_DEFINED(aad.data(), aad.size());
        }
}
