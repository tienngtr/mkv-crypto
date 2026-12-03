// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// Test runner with options to require specific implementations, so that a
// run fails instead of silently skipping an implementation the machine or
// emulator was expected to support.
#include "support.hpp"

#include <gtest/gtest.h>

#include <cstdio>
#include <string_view>

namespace {

using namespace mkv::test;

template <class Backend> bool require(std::span<const Backend> list, std::string_view wanted) {
    for (auto candidate : list)
        if (mkv::backend::name(candidate) == wanted) {
            if (mkv::backend::available(candidate))
                return true;
            std::fprintf(stderr, "required backend unavailable: %.*s\n", int(wanted.size()),
                         wanted.data());
            return false;
        }
    std::fprintf(stderr, "backend not in this build: %.*s\n", int(wanted.size()), wanted.data());
    return false;
}

} // namespace

int main(int argc, char** argv) {
    // GoogleTest removes the options it recognizes.
    testing::InitGoogleTest(&argc, argv);
    for (int i = 1; i < argc; ++i) {
        const std::string_view option(argv[i]);
        const bool cipher = option == "--require-cipher";
        if ((!cipher && option != "--require-ghash") || i + 1 == argc) {
            std::fprintf(stderr, "usage: mkv_tests [gtest options] [--require-cipher NAME]... "
                                 "[--require-ghash NAME]...\n");
            return 2;
        }
        const std::string_view wanted(argv[++i]);
        if (!(cipher ? require(mkv::backend::ciphers(), wanted)
                     : require(mkv::backend::ghashes(), wanted)))
            return 1;
    }
    return RUN_ALL_TESTS();
}
