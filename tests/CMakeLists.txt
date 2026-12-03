# SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
# SPDX-License-Identifier: MIT
# The unit tests, with GoogleTest. tests/consumer is a separate project that
# CI builds against the source tree and the installed package.

if(MKV_SYSTEM_GTEST)
  find_package(GTest 1.14 CONFIG REQUIRED)
else()
  include(FetchContent)
  # Plain variables set GoogleTest's options (policy CMP0077) without
  # overwriting a parent project's cache.
  set(BUILD_GMOCK OFF)
  set(INSTALL_GTEST OFF)
  # Match the runtime library CMake selects for MSVC targets.
  set(gtest_force_shared_crt ON)
  if(EMSCRIPTEN)
    set(gtest_disable_pthreads ON)
  endif()
  FetchContent_Declare(googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.18.0.tar.gz
    URL_HASH SHA256=6e3191c1455468b3fc35a417fb565c1c5071aee1b7e7f85e30cf48a98d37d8b5
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  FetchContent_MakeAvailable(googletest)
endif()

add_executable(mkv_tests
  main.cpp
  aes.cpp
  backend_test.cpp
  gcm_aes_test.cpp
  ctr_test.cpp
  ecb_test.cpp
  xts_test.cpp
  gcm_test.cpp
  gmac_test.cpp
  mkv128_test.cpp
  secure_zero_test.cpp)
if(mkv_arch STREQUAL "x86")
  target_sources(mkv_tests PRIVATE arch/x86_test.cpp)
elseif(mkv_arch STREQUAL "arm64")
  target_sources(mkv_tests PRIVATE arch/arm64_test.cpp)
elseif(mkv_arch STREQUAL "wasm")
  target_sources(mkv_tests PRIVATE arch/wasm_test.cpp)
endif()
target_include_directories(mkv_tests PRIVATE "${PROJECT_SOURCE_DIR}/src" .)
target_link_libraries(mkv_tests PRIVATE mkv::crypto GTest::gtest)
include(GoogleTest)
# Discover the test cases when CTest runs, which also works for
# cross-compiled tests through CMAKE_CROSSCOMPILING_EMULATOR.
gtest_discover_tests(mkv_tests DISCOVERY_MODE PRE_TEST)

# The x86 SIMD kernels this machine lacks, under Intel SDE's Sapphire
# Rapids model (GFNI, AVX-512 VBMI, VPCLMULQDQ), with the label sde (about
# 20 seconds; select them with ctest -L '^sde$'). fuzz/CMakeLists.txt adds
# the corpus replays under SDE.
if(MKV_SDE AND mkv_arch STREQUAL "x86")
  add_test(NAME mkv_tests_sde
    COMMAND "${MKV_SDE}" -spr -- $<TARGET_FILE:mkv_tests> --require-cipher x86-gfni
      --require-cipher x86-avx512-vbmi --require-ghash x86-vpclmul)
  set_tests_properties(mkv_tests_sde PROPERTIES LABELS sde)
endif()
