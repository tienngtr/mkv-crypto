# SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
# SPDX-License-Identifier: MIT
# Newer policies where available; CMP0128 (3.22) makes CXX_EXTENSIONS apply
# even when the compiler's default standard is new enough.
cmake_minimum_required(VERSION 3.21...3.31)
project(mkv_crypto VERSION 0.1.0 LANGUAGES CXX)

option(MKV_PORTABLE_ONLY "Build only the portable implementations" OFF)
option(MKV_WASM_SIMD128 "Use SIMD128 in WebAssembly builds, which then need an engine with it" ON)
option(MKV_WASM_RELAXED_SIMD
  "Also use relaxed SIMD in WebAssembly builds, which then need an engine with it" OFF)
option(MKV_GCM_FAST_REJECT "Verify tags before generating payload keystream" OFF)
option(MKV_INSTALL "Install the MKV Crypto library and CMake package" "${PROJECT_IS_TOP_LEVEL}")
option(MKV_BUILD_TESTS "Build the tests when another project adds MKV Crypto (BUILD_TESTING otherwise)" OFF)
option(MKV_SYSTEM_GTEST "Use an installed GoogleTest instead of downloading it" OFF)
set(MKV_SDE "" CACHE FILEPATH "Intel SDE (sde64) for the sde-labelled tests")
option(MKV_BUILD_FUZZERS "Build the libFuzzer targets (Clang only)" OFF)
option(MKV_BUILD_BENCHMARK "Build the benchmark, with the OpenSSL comparison if found" OFF)

# Standard C++20, without GNU extensions, for every target of this project.
set(CMAKE_CXX_EXTENSIONS OFF)

# Pick the architecture-specific implementations for the target. Anything
# without them, or with a compiler they do not support, uses the portable code.
# That includes macOS universal builds (several CMAKE_OSX_ARCHITECTURES),
# whose files are compiled once for every architecture.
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

# Static only: the library exports no symbols from a shared object, and
# consumers link it into their own libraries (it is position-independent).
add_library(mkv_crypto STATIC
  src/backend.cpp
  src/secure_zero.cpp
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

if(PROJECT_IS_TOP_LEVEL)
  include(CTest)
  set(mkv_build_tests "${BUILD_TESTING}")
else()
  set(mkv_build_tests "${MKV_BUILD_TESTS}")
endif()

# Keep the test, fuzz and benchmark programs at the top of the build
# directory, where the scripts, CI and documentation run them.
if(NOT CMAKE_RUNTIME_OUTPUT_DIRECTORY)
  set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
endif()

if(mkv_build_tests)
  enable_testing()
  add_subdirectory(tests)
endif()
if(mkv_build_tests OR MKV_BUILD_FUZZERS)
  add_subdirectory(fuzz)
endif()
if(MKV_BUILD_BENCHMARK)
  add_subdirectory(bench)
endif()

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
