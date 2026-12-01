# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.20)
project(mkv_crypto VERSION 0.1.0 LANGUAGES CXX)

option(MKV_PORTABLE_ONLY "Build only the portable implementations" OFF)
option(MKV_WASM_SIMD128 "Use SIMD128 in WebAssembly builds, which then need an engine with it" ON)
option(MKV_WASM_RELAXED_SIMD
  "Also use relaxed SIMD in WebAssembly builds, which then need an engine with it" OFF)
option(MKV_GCM_FAST_REJECT "Verify tags before generating payload keystream" OFF)

# Pick the architecture-specific implementations for the target. Anything
# without them, or with a compiler they do not support, uses the portable code.
set(mkv_arch portable)
if(NOT MKV_PORTABLE_ONLY)
  list(LENGTH CMAKE_OSX_ARCHITECTURES mkv_osx_arch_count)
  if(mkv_osx_arch_count GREATER 0)
    set(mkv_target_processor "${CMAKE_OSX_ARCHITECTURES}")
  else()
    set(mkv_target_processor "${CMAKE_SYSTEM_PROCESSOR}")
  endif()
  if(mkv_target_processor MATCHES "^(x86_64|amd64|AMD64)$"
     AND CMAKE_SIZEOF_VOID_P EQUAL 8
     AND CMAKE_CXX_COMPILER_FRONTEND_VARIANT MATCHES "^(GNU|MSVC)$")
    set(mkv_arch x86)
  elseif(mkv_target_processor MATCHES "^(aarch64|arm64|ARM64)$"
         AND CMAKE_SIZEOF_VOID_P EQUAL 8
         AND CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "GNU")
    set(mkv_arch arm64)
  elseif(EMSCRIPTEN AND MKV_WASM_SIMD128)
    set(mkv_arch wasm)
  endif()
endif()
message(STATUS "MKV Crypto: using ${mkv_arch} implementations")

add_library(mkv_crypto STATIC
  src/backend.cpp
  src/engine/portable.cpp
  src/engine/setup.cpp
  src/gcm/gcm.cpp
  src/gcm/ghash_portable.cpp
  src/gcm/gmac.cpp
  src/gcm/many.cpp
  src/gcm/seal_open.cpp
  src/mkv128/key_schedule.cpp
  src/mkv128/portable.cpp
  src/raw/ctr.cpp
  src/raw/ecb.cpp
  src/raw/xts.cpp)
add_library(mkv::crypto ALIAS mkv_crypto)
target_include_directories(mkv_crypto PUBLIC
  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>")
target_include_directories(mkv_crypto PRIVATE src)
target_compile_features(mkv_crypto PUBLIC cxx_std_20)
if(CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
  target_compile_options(mkv_crypto PRIVATE /W4 /permissive-)
else()
  target_compile_options(mkv_crypto PRIVATE -Wall -Wextra -Wpedantic)
endif()
# Link-time optimization could inline code built for optional instructions
# into the baseline dispatch paths.
set_target_properties(mkv_crypto PROPERTIES
  EXPORT_NAME crypto
  INTERPROCEDURAL_OPTIMIZATION OFF
  POSITION_INDEPENDENT_CODE ON)

if(mkv_arch STREQUAL "x86")
  target_sources(mkv_crypto PRIVATE
    src/arch/x86/dispatch.cpp
    src/arch/x86/ssse3.cpp
    src/arch/x86/avx2.cpp
    src/arch/x86/gfni.cpp
    src/arch/x86/vbmi.cpp
    src/arch/x86/pclmul.cpp
    src/arch/x86/vpclmul.cpp)
  # The instruction set options of each file, for GNU-style drivers.
  set(mkv_x86_baseline -march=x86-64)
  set(mkv_x86_ssse3 -mssse3)
  set(mkv_x86_avx2 -mavx2)
  set(mkv_x86_gfni -mavx2 -mgfni)
  set(mkv_x86_vbmi -mavx512f -mavx512bw -mavx512vbmi -mgfni)
  set(mkv_x86_pclmul -mssse3 -mpclmul)
  set(mkv_x86_vpclmul -mavx2 -mpclmul -mvpclmulqdq)
  if(CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
      # clang-cl takes the same options after /clang:.
      foreach(mkv_set baseline ssse3 avx2 gfni vbmi pclmul vpclmul)
        list(TRANSFORM mkv_x86_${mkv_set} PREPEND "/clang:")
      endforeach()
    else()
      # MSVC compiles any intrinsic without options, and x64 always has
      # SSE2. /arch:AVX2 and /arch:AVX512 make it use VEX encodings in the
      # whole file, so that 128-bit operations next to 256-bit ones do not
      # pay SSE-AVX transition penalties.
      set(mkv_x86_baseline "")
      set(mkv_x86_ssse3 "")
      set(mkv_x86_avx2 /arch:AVX2)
      set(mkv_x86_gfni /arch:AVX2)
      set(mkv_x86_vbmi /arch:AVX512)
      set(mkv_x86_pclmul "")
      set(mkv_x86_vpclmul /arch:AVX2)
    endif()
  endif()
  # Keep the optional instructions out of the baseline paths, even when the
  # parent project sets -march.
  target_compile_options(mkv_crypto PRIVATE ${mkv_x86_baseline})
  foreach(mkv_set ssse3 avx2 gfni vbmi pclmul vpclmul)
    set_source_files_properties(src/arch/x86/${mkv_set}.cpp PROPERTIES
      COMPILE_OPTIONS "${mkv_x86_${mkv_set}}")
  endforeach()
elseif(mkv_arch STREQUAL "arm64")
  # Advanced SIMD is part of the baseline; keep PMULL out of the other files.
  target_compile_options(mkv_crypto PRIVATE -march=armv8-a)
  target_sources(mkv_crypto PRIVATE
    src/arch/arm64/dispatch.cpp
    src/arch/arm64/neon.cpp
    src/arch/arm64/neon_sha3.cpp
    src/arch/arm64/pmull.cpp)
  set_source_files_properties(src/arch/arm64/pmull.cpp PROPERTIES COMPILE_OPTIONS "-march=armv8-a+aes")
  set_source_files_properties(src/arch/arm64/neon_sha3.cpp PROPERTIES
    COMPILE_OPTIONS "-march=armv8.2-a+sha3")
elseif(mkv_arch STREQUAL "wasm")
  # A module validates as a whole, so SIMD128 in one file already requires
  # it from the engine, and the portable GHASH uses it too. Auto-vectorized
  # 64-bit multiplications made portable-mul 20% slower under V8 on x86-64.
  target_compile_options(mkv_crypto PRIVATE -msimd128 -fno-vectorize -fno-slp-vectorize)
  if(MKV_WASM_RELAXED_SIMD)
    target_compile_options(mkv_crypto PRIVATE -mrelaxed-simd)
  endif()
  target_sources(mkv_crypto PRIVATE
    src/arch/wasm/dispatch.cpp
    src/arch/wasm/simd128.cpp
    src/arch/wasm/simd128_ghash.cpp)
else()
  target_sources(mkv_crypto PRIVATE src/arch/portable/dispatch.cpp)
endif()

if(MKV_GCM_FAST_REJECT)
  target_compile_definitions(mkv_crypto PRIVATE MKV_GCM_FAST_REJECT)
endif()

if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
  set(mkv_standalone ON)
  include(CTest)
  set(mkv_build_tests "${BUILD_TESTING}")
else()
  set(mkv_standalone OFF)
  option(MKV_BUILD_TESTS "Build MKV Crypto tests in the parent project" OFF)
  set(mkv_build_tests "${MKV_BUILD_TESTS}")
endif()

# The fuzz targets, fuzz/<name>_fuzz.cpp with the seed corpus
# fuzz/corpus/<name>: GCM and GMAC, and the modes of the raw cipher.
set(mkv_fuzz_targets gcm blocks)

if(mkv_build_tests)
  enable_testing()
  option(MKV_SYSTEM_GTEST "Use an installed GoogleTest instead of downloading it" OFF)
  if(MKV_SYSTEM_GTEST)
    find_package(GTest 1.14 CONFIG REQUIRED)
  else()
    include(FetchContent)
    set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    # Match the runtime library CMake selects for MSVC targets.
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    if(EMSCRIPTEN)
      set(gtest_disable_pthreads ON CACHE BOOL "" FORCE)
    endif()
    FetchContent_Declare(googletest
      URL https://github.com/google/googletest/archive/refs/tags/v1.18.0.tar.gz
      URL_HASH SHA256=6e3191c1455468b3fc35a417fb565c1c5071aee1b7e7f85e30cf48a98d37d8b5
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    FetchContent_MakeAvailable(googletest)
  endif()

  add_executable(mkv_tests
    tests/main.cpp
    tests/aes.cpp
    tests/backend_test.cpp
    tests/gcm_aes_test.cpp
    tests/ctr_test.cpp
    tests/ecb_test.cpp
    tests/xts_test.cpp
    tests/gcm_test.cpp
    tests/gmac_test.cpp
    tests/mkv128_test.cpp)
  if(mkv_arch STREQUAL "x86")
    target_sources(mkv_tests PRIVATE tests/arch/x86_test.cpp)
  elseif(mkv_arch STREQUAL "arm64")
    target_sources(mkv_tests PRIVATE tests/arch/arm64_test.cpp)
  elseif(mkv_arch STREQUAL "wasm")
    target_sources(mkv_tests PRIVATE tests/arch/wasm_test.cpp)
  endif()
  target_include_directories(mkv_tests PRIVATE src tests)
  target_link_libraries(mkv_tests PRIVATE mkv::crypto GTest::gtest)
  include(GoogleTest)
  # Discover the test cases when CTest runs, which also works for
  # cross-compiled tests through CMAKE_CROSSCOMPILING_EMULATOR.
  gtest_discover_tests(mkv_tests DISCOVERY_MODE PRE_TEST)

  # Replay the fuzzers' seed corpora without libFuzzer, with every compiler.
  # A libFuzzer build replays them when fuzzing instead.
  if(NOT MKV_BUILD_FUZZERS)
    foreach(target IN LISTS mkv_fuzz_targets)
      add_executable(mkv_fuzz_${target}_replay fuzz/${target}_fuzz.cpp fuzz/replay.cpp)
      target_link_libraries(mkv_fuzz_${target}_replay PRIVATE mkv::crypto)
      if(EMSCRIPTEN)
        # Read the corpus from the host file system under Node.js.
        target_link_options(mkv_fuzz_${target}_replay PRIVATE -sNODERAWFS=1)
      endif()
      add_test(NAME fuzz_${target}_corpus
        COMMAND mkv_fuzz_${target}_replay "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${target}")
    endforeach()
  endif()

  # The x86 SIMD kernels this machine lacks, under Intel SDE's Sapphire
  # Rapids model (GFNI, AVX-512 VBMI, VPCLMULQDQ): the unit tests with the
  # label sde (about 20 seconds; select them with ctest -L '^sde$') and the
  # fuzz corpus replays with the label sde-corpus (about a minute).
  set(MKV_SDE "" CACHE FILEPATH "Intel SDE (sde64) for the sde-labelled tests")
  if(MKV_SDE AND mkv_arch STREQUAL "x86")
    set(mkv_sde_backends x86-gfni x86-avx512-vbmi x86-vpclmul)
    add_test(NAME mkv_tests_sde
      COMMAND "${MKV_SDE}" -spr -- $<TARGET_FILE:mkv_tests> --require-cipher x86-gfni
        --require-cipher x86-avx512-vbmi --require-ghash x86-vpclmul)
    set_tests_properties(mkv_tests_sde PROPERTIES LABELS sde)
    if(NOT MKV_BUILD_FUZZERS)
      foreach(target IN LISTS mkv_fuzz_targets)
        add_test(NAME fuzz_${target}_corpus_sde
          COMMAND "${MKV_SDE}" -spr -- $<TARGET_FILE:mkv_fuzz_${target}_replay>
            "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${target}")
        string(REPLACE ";" " " mkv_sde_require "${mkv_sde_backends}")
        set_tests_properties(fuzz_${target}_corpus_sde PROPERTIES LABELS sde-corpus
          ENVIRONMENT "MKV_FUZZ_REQUIRE=${mkv_sde_require}")
      endforeach()
    endif()
  endif()
endif()

option(MKV_INSTALL "Install the MKV Crypto library and CMake package" "${mkv_standalone}")
if(MKV_INSTALL)
  include(GNUInstallDirs)
  include(CMakePackageConfigHelpers)
  target_include_directories(mkv_crypto PUBLIC "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
  set(mkv_package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/mkv_crypto")
  configure_package_config_file(cmake/mkv_cryptoConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/mkv_cryptoConfig.cmake"
    INSTALL_DESTINATION "${mkv_package_dir}")
  write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/mkv_cryptoConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}" COMPATIBILITY SameMinorVersion)

  install(TARGETS mkv_crypto EXPORT mkv_cryptoTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
  install(DIRECTORY include/mkv DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
  install(FILES LICENSE DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/mkv_crypto")
  install(EXPORT mkv_cryptoTargets NAMESPACE mkv:: DESTINATION "${mkv_package_dir}")
  install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/mkv_cryptoConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/mkv_cryptoConfigVersion.cmake"
    DESTINATION "${mkv_package_dir}")
endif()

option(MKV_BUILD_FUZZERS "Build the libFuzzer targets (Clang only)" OFF)
if(MKV_BUILD_FUZZERS)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "MKV_BUILD_FUZZERS requires Clang with libFuzzer")
  endif()
  # Instrument the library for coverage and check it with sanitizers too.
  set(mkv_fuzz_sanitizers address,undefined)
  target_compile_options(mkv_crypto PRIVATE
    -fsanitize=fuzzer-no-link,${mkv_fuzz_sanitizers} -fno-omit-frame-pointer
    "-fsanitize-coverage-ignorelist=${CMAKE_CURRENT_SOURCE_DIR}/fuzz/coverage_ignorelist.txt")
  foreach(target IN LISTS mkv_fuzz_targets)
    add_executable(mkv_fuzz_${target} fuzz/${target}_fuzz.cpp)
    target_link_libraries(mkv_fuzz_${target} PRIVATE mkv::crypto)
    target_compile_options(mkv_fuzz_${target} PRIVATE -fsanitize=fuzzer,${mkv_fuzz_sanitizers})
    target_link_options(mkv_fuzz_${target} PRIVATE -fsanitize=fuzzer,${mkv_fuzz_sanitizers})
  endforeach()
endif()

option(MKV_BUILD_BENCHMARK "Build the benchmark, with the OpenSSL comparison if found" OFF)
if(MKV_BUILD_BENCHMARK)
  find_package(OpenSSL COMPONENTS Crypto)
  add_executable(mkv_bench bench/bench.cpp)
  target_link_libraries(mkv_bench PRIVATE mkv::crypto)
  if(OpenSSL_FOUND)
    target_link_libraries(mkv_bench PRIVATE OpenSSL::Crypto)
    target_compile_definitions(mkv_bench PRIVATE MKV_BENCH_OPENSSL)
  else()
    message(STATUS "MKV Crypto: OpenSSL not found, benchmarking without the AES comparison")
  endif()
  # Single-operation microbenchmarks with nanobench (MIT), fetched for
  # benchmark builds only.
  include(FetchContent)
  FetchContent_Declare(nanobench
    URL https://github.com/martinus/nanobench/archive/refs/tags/v4.6.0.tar.gz
    URL_HASH SHA256=80fe0835e85da6acc57285354d86b17d5d1dc7182432a5eaea3b2098a17d4c26
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  FetchContent_MakeAvailable(nanobench)
  add_executable(mkv_microbench bench/microbench.cpp)
  target_link_libraries(mkv_microbench PRIVATE mkv::crypto nanobench::nanobench)
  if(mkv_arch STREQUAL "x86" OR mkv_arch STREQUAL "arm64")
    # Runs single kernels for bench/kernel_cycles.py and perf stat.
    add_executable(mkv_kernel_cycles bench/kernel_cycles.cpp)
    target_include_directories(mkv_kernel_cycles PRIVATE src)
    target_link_libraries(mkv_kernel_cycles PRIVATE mkv::crypto)
  endif()
endif()
