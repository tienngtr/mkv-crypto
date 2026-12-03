# SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
# SPDX-License-Identifier: MIT
# The benchmarks; docs/development/benchmarking.md describes them.

find_package(OpenSSL COMPONENTS Crypto)
add_executable(mkv_bench bench.cpp)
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
add_executable(mkv_microbench microbench.cpp)
target_link_libraries(mkv_microbench PRIVATE mkv::crypto nanobench::nanobench)

if(mkv_arch STREQUAL "x86" OR mkv_arch STREQUAL "arm64")
  # Runs single kernels for kernel_cycles.py and perf stat.
  add_executable(mkv_kernel_cycles kernel_cycles.cpp)
  target_include_directories(mkv_kernel_cycles PRIVATE "${PROJECT_SOURCE_DIR}/src")
  target_link_libraries(mkv_kernel_cycles PRIVATE mkv::crypto)
endif()
