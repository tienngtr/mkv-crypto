# SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
# SPDX-License-Identifier: MIT
# The fuzz targets, <name>_fuzz.cpp with the seed corpus corpus/<name>:
# GCM and GMAC, and the modes of the raw cipher. fuzz/run.sh runs them.
set(mkv_fuzz_targets gcm blocks)

if(MKV_BUILD_FUZZERS)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "MKV_BUILD_FUZZERS requires Clang with libFuzzer")
  endif()
  # Instrument the library for coverage and check it with sanitizers too.
  set(mkv_fuzz_sanitizers address,undefined)
  target_compile_options(mkv_crypto PRIVATE
    -fsanitize=fuzzer-no-link,${mkv_fuzz_sanitizers} -fno-omit-frame-pointer
    "-fsanitize-coverage-ignorelist=${CMAKE_CURRENT_SOURCE_DIR}/coverage_ignorelist.txt")
  foreach(target IN LISTS mkv_fuzz_targets)
    add_executable(mkv_fuzz_${target} ${target}_fuzz.cpp)
    target_link_libraries(mkv_fuzz_${target} PRIVATE mkv::crypto)
    target_compile_options(mkv_fuzz_${target} PRIVATE -fsanitize=fuzzer,${mkv_fuzz_sanitizers})
    target_link_options(mkv_fuzz_${target} PRIVATE -fsanitize=fuzzer,${mkv_fuzz_sanitizers})
  endforeach()
  # A libFuzzer build replays the corpora when fuzzing instead.
  return()
endif()

# Replay the seed corpora without libFuzzer as tests, with every compiler,
# and under Intel SDE with the label sde-corpus (about a minute).
foreach(target IN LISTS mkv_fuzz_targets)
  add_executable(mkv_fuzz_${target}_replay ${target}_fuzz.cpp replay.cpp)
  target_link_libraries(mkv_fuzz_${target}_replay PRIVATE mkv::crypto)
  if(EMSCRIPTEN)
    # Read the corpus from the host file system under Node.js.
    target_link_options(mkv_fuzz_${target}_replay PRIVATE -sNODERAWFS=1)
  endif()
  set(mkv_corpus "${CMAKE_CURRENT_SOURCE_DIR}/corpus/${target}")
  add_test(NAME fuzz_${target}_corpus COMMAND mkv_fuzz_${target}_replay "${mkv_corpus}")
  if(MKV_SDE AND mkv_arch STREQUAL "x86")
    add_test(NAME fuzz_${target}_corpus_sde
      COMMAND "${MKV_SDE}" -spr -- $<TARGET_FILE:mkv_fuzz_${target}_replay> "${mkv_corpus}")
    set_tests_properties(fuzz_${target}_corpus_sde PROPERTIES LABELS sde-corpus
      ENVIRONMENT "MKV_FUZZ_REQUIRE=x86-gfni x86-avx512-vbmi x86-vpclmul")
  endif()
endforeach()
