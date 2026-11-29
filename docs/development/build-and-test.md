# Building and testing

Use CMake 3.20 or later and a C++20 compiler. Local development mainly uses
GCC or Clang on x86-64 Linux. Run these commands from the repository root.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Set `CXX=g++` or `CXX=clang++` when configuring a fresh build directory to
select a compiler. The [CI workflow](../../.github/workflows/ci.yml) runs
both compilers and also checks vendored source and installed-package
integration. It also runs the tests on these targets:

- Android arm64-v8a and armeabi-v7a under QEMU, and Android x86_64 natively
  with the x86 implementations, all built with the NDK
- WebAssembly built with Emscripten and run under Node.js
- Linux on riscv64 and on s390x (big-endian) under QEMU
- the unit tests under AddressSanitizer and UndefinedBehaviorSanitizer, with
  GCC and Clang, for the x86 and portable-only builds
- a five-minute run of the GCM fuzzer
- Windows with MSVC and macOS with Apple Clang on arm64

The configure step reports which implementations it selected. x86-64 targets
with a GNU-style compiler driver use the x86 implementations. Other targets
use the portable ones.

When using `add_subdirectory` from another project, set `MKV_BUILD_TESTS=ON`
in the parent project to enable the tests.

## Unit tests

The unit tests use [GoogleTest](https://github.com/google/googletest). The
configure step downloads a pinned release when tests are enabled. Set
`MKV_SYSTEM_GTEST=ON` to use an installed GoogleTest instead, such as a
distribution package. The library itself never depends on GoogleTest.

CTest lists each test case separately. Run a subset directly with
GoogleTest's filter, which helps under slow emulators.

```sh
build/mkv_tests --gtest_filter='Gcm.*'
```

| File | Covers |
|---|---|
| `tests/mkv128_test.cpp` | MKV-128 key schedule and block function against TCVN 14263:2024 |
| `tests/gcm_aes_test.cpp` | The GCM code with AES engines against NIST CAVP AES-GCM vectors |
| `tests/gcm_test.cpp` | MKV-128-GCM fixtures, rejection, argument checks and agreement with the portable implementation |
| `tests/backend_test.cpp` | Implementation lists, availability and selection |
| `tests/arch/<arch>_test.cpp` | Architecture kernels, compiled only for that architecture |
| `tests/support.hpp` | Shared helpers, including iteration over every available implementation |
| `tests/aes.cpp` | A portable AES used only by the tests |
| `tests/tcvn_vectors.hpp`, `tests/aes_gcm_vectors.hpp` | The TCVN and NIST test vectors |

Tests must stay portable to other test runners, such as Zephyr's Ztest and
a minimal runner for bare-metal microcontrollers. Use only `TEST`, `TEST_F`,
`GTEST_SKIP` and the `EXPECT_` and `ASSERT_` macros for booleans, equality
and comparisons, with `<<` messages. Cover implementations with explicit
loops instead of parameterized or typed tests, and do not use gMock, death
tests or exception assertions. Prefer fixed-size buffers to the heap and
iostreams in test code.

## Build variants

Use separate build directories for the portable-only and fast-reject
variants tested in CI. The portable-only build leaves out `src/arch/x86/`,
as on other architectures. Automatic dispatch selects the portable cipher and
GHASH, and `mkv::backend::available` reports the x86 implementations as
unavailable.

```sh
cmake -S . -B build-portable -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DMKV_PORTABLE_ONLY=ON
cmake --build build-portable --parallel
ctest --test-dir build-portable --output-on-failure
```

The fast-reject build computes the tag mask separately for opens with a fast
open path (the AVX2 prefix, GFNI and AVX-512 VBMI ciphers) and waits for
authentication before generating payload keystream. The test run explicitly
requires the AVX2 prefix cipher. Run it on a host with SSSE3, AVX2, and OS
support for YMM state, and under Intel SDE for the other two.

```sh
cmake -S . -B build-fast -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DMKV_GCM_FAST_REJECT=ON
cmake --build build-fast --parallel
build-fast/mkv_tests --require-cipher x86-avx2-prefix
```

### Testing other targets locally

Static test binaries for other architectures run under QEMU user emulation
(`qemu-aarch64`, `qemu-arm`). For Android, configure with the NDK toolchain
file and let CTest use the emulator.

```sh
cmake -S . -B build-android -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=24 \
  -DCMAKE_EXE_LINKER_FLAGS=-static \
  -DCMAKE_CROSSCOMPILING_EMULATOR=qemu-aarch64
cmake --build build-android --parallel
ctest --test-dir build-android --output-on-failure
```

For WebAssembly, configure through `emcmake`. CTest runs the tests with
Node.js.

```sh
emcmake cmake -S . -B build-wasm -DCMAKE_BUILD_TYPE=Release
cmake --build build-wasm --parallel
ctest --test-dir build-wasm --output-on-failure
```

## Fuzzing

`fuzz/gcm_fuzz.cpp` is a differential libFuzzer target. For every
implementation available on the machine, it checks that sealing matches
the portable implementation, that opening recovers the message, that a
single flipped bit in the tag or ciphertext is rejected without writing
output, and that in-place calls match. The input chooses the key, nonce,
AAD, message length up to 4,200 bytes and buffer alignment, so SIMD batch
and tail sizes are reached early. Building it requires Clang, and it also
instruments the library with AddressSanitizer and
UndefinedBehaviorSanitizer.

```sh
CXX=clang++ cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DBUILD_TESTING=OFF -DMKV_BUILD_FUZZERS=ON
cmake --build build-fuzz --parallel
mkdir -p corpus
build-fuzz/mkv_fuzz_gcm -max_total_time=600 corpus
```

Run it under Intel SDE to cover GFNI and AVX-512 VBMI on machines without
them. A failing input is saved as `crash-*` and can be replayed by passing
the file to the fuzzer.

## Backend validation

The block cipher and the mode are tested separately. The MKV-128 key
schedule and block function are checked against TCVN 14263:2024, including
every round key. The GCM code is checked against 168 NIST CAVP AES-GCM
vectors by running it with AES engines that also exercise its CTR batching
and fast open paths, so mode bugs show up independently of MKV-128.
MKV-128-GCM itself is checked with synthetic fixtures generated
independently of this code. The tests cover the AEAD fixtures, counter
carries, unaligned buffers, batch boundaries, invalid lengths and rejection
of altered ciphertext and tags. They check that successful in-place opening
recovers the plaintext and that failed authentication leaves the output
untouched. Baseline and SSSE3 ran under QEMU. GFNI and VBMI ran under
[Intel SDE](https://www.intel.com/content/www/us/en/download/684897/intel-software-development-emulator.html).

The unit tests run every implementation listed by
`mkv::backend::ciphers()` and `mkv::backend::ghashes()` that the machine
supports. Use `--require-cipher`
or `--require-ghash` to fail the run when a named implementation is
unavailable. For example, use an accelerated Release build to test both
GFNI and AVX-512 VBMI under Intel SDE.

```sh
sde64 -icx -- build/mkv_tests --require-cipher x86-gfni \
  --require-cipher x86-avx512-vbmi
```

The optional Memcheck probe checks key expansion and sealing for secret-dependent
branches or addresses in backends supported by Memcheck’s CPU emulation.
Local SDE trace comparisons checked instruction and memory-address sequences
across different keys and data on the GFNI, VBMI and VPCLMUL paths.

Install Valgrind and its headers, then compile the probe against the library
from the default build above. Static linking lets Valgrind run on Linux
systems with stripped loader symbols.

```sh
c++ -O2 -static -std=c++20 -Iinclude tests/taint.cpp build/libmkv_crypto.a \
  -o build/mkv_taint
valgrind --error-exitcode=1 build/mkv_taint
```

The probe checks the instructions exercised on the tested compiler builds.

## Building without CMake

With another build system, compile the sources below as separate C++20
translation units. Expose `include/` publicly and `src/` privately.

| Sources | Use |
|---|---|
| `src/backend.cpp`, `src/gcm/*.cpp`, `src/mkv128/*.cpp` | Always |
| `src/arch/portable/dispatch.cpp` | Targets without x86 implementations |
| `src/arch/x86/*.cpp` | x86-64 with GCC or Clang, instead of the portable dispatch |

For x86-64, use `-march=x86-64` for every source file and add the following
flags by file to preserve runtime dispatch.

| Source file | Additional flags |
|---|---|
| `src/arch/x86/ssse3.cpp` | `-mssse3` |
| `src/arch/x86/avx2.cpp` | `-mavx2` |
| `src/arch/x86/gfni.cpp` | `-mavx2 -mgfni` |
| `src/arch/x86/vbmi.cpp` | `-mavx512f -mavx512bw -mavx512vbmi -mgfni` |
| `src/arch/x86/pclmul.cpp` | `-mssse3 -mpclmul` |
| `src/arch/x86/vpclmul.cpp` | `-mavx2 -mpclmul -mvpclmulqdq` |

For a fast-reject build, define `MKV_GCM_FAST_REJECT` when compiling
`src/gcm/gcm.cpp`. Do not enable link-time optimization for the x86
sources, since it could move optional instructions into baseline code.
