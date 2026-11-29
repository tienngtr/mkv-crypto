cmake_minimum_required(VERSION 3.20)
project(mkv_gcm_x86 VERSION 0.1.0 LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$"
   OR MSVC)
  message(FATAL_ERROR "Use x86-64 with GCC or Clang and a GNU-style driver")
endif()

option(MKV_GCM_SCALAR_ONLY "Build only the scalar MKV and GHASH backends" OFF)
add_library(mkv_gcm STATIC src/backend.cpp
  src/gcm/gcm.cpp src/gcm/ghash_portable.cpp src/mkv128/key_schedule.cpp src/mkv128/portable.cpp)
add_library(mkv::gcm ALIAS mkv_gcm)
target_include_directories(mkv_gcm PUBLIC
  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>")
target_include_directories(mkv_gcm PRIVATE src)
target_compile_features(mkv_gcm PUBLIC cxx_std_20)
target_compile_options(mkv_gcm PRIVATE -Wall -Wextra -Wpedantic -march=x86-64)
# Keep the optional instructions out of the baseline dispatch paths.
set_target_properties(mkv_gcm PROPERTIES
  EXPORT_NAME gcm
  INTERPROCEDURAL_OPTIMIZATION OFF
  POSITION_INDEPENDENT_CODE ON)
option(MKV_GCM_FAST_REJECT "Verify AVX2 tags before generating payload keystream" OFF)
if(MKV_GCM_SCALAR_ONLY)
  target_sources(mkv_gcm PRIVATE src/arch/portable/dispatch.cpp)
else()
  target_sources(mkv_gcm PRIVATE src/arch/x86/dispatch.cpp src/arch/x86/gcm.cpp
    src/arch/x86/ssse3.cpp src/arch/x86/avx2.cpp src/arch/x86/gfni.cpp src/arch/x86/vbmi.cpp src/arch/x86/pclmul.cpp src/arch/x86/vpclmul.cpp)
  set_source_files_properties(src/arch/x86/ssse3.cpp PROPERTIES COMPILE_OPTIONS "-mssse3")
  set_source_files_properties(src/arch/x86/avx2.cpp PROPERTIES COMPILE_OPTIONS "-mavx2")
  set_source_files_properties(src/arch/x86/gfni.cpp PROPERTIES COMPILE_OPTIONS "-mavx2;-mgfni")
  set_source_files_properties(src/arch/x86/vbmi.cpp PROPERTIES
    COMPILE_OPTIONS "-mavx512f;-mavx512bw;-mavx512vbmi;-mgfni")
  set_source_files_properties(src/arch/x86/pclmul.cpp PROPERTIES COMPILE_OPTIONS "-mssse3;-mpclmul")
  set_source_files_properties(src/arch/x86/vpclmul.cpp PROPERTIES
    COMPILE_OPTIONS "-mavx2;-mpclmul;-mvpclmulqdq")
  if(MKV_GCM_FAST_REJECT)
    target_compile_definitions(mkv_gcm PRIVATE MKV_GCM_FAST_REJECT)
  endif()
endif()

if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
  set(mkv_gcm_standalone ON)
  include(CTest)
  set(mkv_gcm_build_tests "${BUILD_TESTING}")
else()
  set(mkv_gcm_standalone OFF)
  option(MKV_GCM_BUILD_TESTS "Build MKV-GCM tests in the parent project" OFF)
  set(mkv_gcm_build_tests "${MKV_GCM_BUILD_TESTS}")
endif()

if(mkv_gcm_build_tests)
  enable_testing()
  add_executable(mkv_tests tests/test.cpp)
  target_include_directories(mkv_tests PRIVATE src)
  if(NOT MKV_GCM_SCALAR_ONLY)
    target_compile_definitions(mkv_tests PRIVATE MKV_ARCH_X86)
  endif()
  target_link_libraries(mkv_tests PRIVATE mkv::gcm)
  add_test(NAME mkv_gcm COMMAND mkv_tests)
endif()

option(MKV_GCM_INSTALL "Install the MKV-GCM library and CMake package" "${mkv_gcm_standalone}")
if(MKV_GCM_INSTALL)
  include(GNUInstallDirs)
  include(CMakePackageConfigHelpers)
  target_include_directories(mkv_gcm PUBLIC "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
  set(mkv_gcm_package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/mkv_gcm")
  configure_package_config_file(cmake/mkv_gcmConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/mkv_gcmConfig.cmake"
    INSTALL_DESTINATION "${mkv_gcm_package_dir}")
  write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/mkv_gcmConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}" COMPATIBILITY SameMinorVersion)

  install(TARGETS mkv_gcm EXPORT mkv_gcmTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
  install(FILES include/mkv/backend.hpp include/mkv/gcm.hpp include/mkv/types.hpp
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/mkv")
  install(FILES LICENSE DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/mkv_gcm")
  install(EXPORT mkv_gcmTargets NAMESPACE mkv:: DESTINATION "${mkv_gcm_package_dir}")
  install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/mkv_gcmConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/mkv_gcmConfigVersion.cmake"
    DESTINATION "${mkv_gcm_package_dir}")
endif()

option(MKV_BUILD_BENCHMARK "Build the OpenSSL comparison benchmark" OFF)
if(MKV_BUILD_BENCHMARK)
  find_package(OpenSSL REQUIRED COMPONENTS Crypto)
  add_executable(mkv_bench bench/bench.cpp)
  target_link_libraries(mkv_bench PRIVATE mkv::gcm OpenSSL::Crypto)
endif()
