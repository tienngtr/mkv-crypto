# Building and testing

Use CMake 3.21 or later and a C++20 compiler. Local development mainly uses
GCC or Clang on x86-64 Linux. Run these commands from the repository root.

```sh
cmake --preset release
cmake --build --preset release --parallel
ctest --preset release
```

Each preset in [CMakePresets.json](../../CMakePresets.json) builds in
`build-<preset>`, and `cmake --list-presets=all` lists them.

- To select a compiler, set `CXX=g++` or `CXX=clang++` when configuring a
  fresh build directory.
- To configure a preset into another directory, for example one per
  compiler, pass `-B DIR`.
- Without presets, the usual `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release`
  works too.

The [CI workflow](../../.github/workflows/ci.yml) builds with GCC and Clang
on x86-64 Linux, checks vendored-source and installed-package integration,
checks formatting and [REUSE](conventions.md#license-comments) compliance,
and runs the tests on these targets:

- Android, built with NDK r30: arm64-v8a with the AArch64 implementations
  and armeabi-v7a, both under QEMU, and x86_64 natively with the x86
  implementations
- WebAssembly built with Emscripten and run under Node.js, with SIMD128,
  without it, and with relaxed SIMD
- Linux with GCC on aarch64, riscv64 and s390x (big-endian), under QEMU
- AddressSanitizer and UndefinedBehaviorSanitizer, with GCC and Clang, for
  the x86 and portable-only builds
- both fuzz targets for 150 seconds each, on x86-64 and AArch64 runners
- Windows x64 with MSVC and with clang-cl, with the x86 implementations, and
  macOS with Apple Clang on arm64, with the AArch64 implementations

The configure step reports which implementations it selected. x86-64
targets with GCC, Clang, MSVC or clang-cl use the x86 implementations, and
64-bit little-endian Arm targets with a GNU-style compiler driver the AArch64
ones, and Emscripten the WebAssembly SIMD128 one. Other targets use the
portable ones.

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
build-release/mkv_tests --gtest_filter='Gcm.*'
```

| File | Covers |
|---|---|
| `tests/mkv128_test.cpp` | The S-box against the specification's table, and the MKV-128 key schedule, block function and inverse cipher against TCVN 14263:2024, and the portable batches |
| `tests/gcm_aes_test.cpp` | The GCM and GMAC code with AES engines against NIST CAVP and Wycheproof AES-GCM vectors |
| `tests/gcm_test.cpp` | MKV-128-GCM fixtures, rejection, argument checks and agreement with the portable implementation |
| `tests/ctr_test.cpp` | The CTR code with AES engines against NIST SP 800-38A, and `mkv::raw::Ctr`: GCM fixtures, start counters across byte carries and up to 2^32 - 1, rejection and agreement with the portable implementation |
| `tests/gmac_test.cpp` | MKV-128-GMAC agreement with GCM, verification and implementation selection |
| `tests/xts_test.cpp` | The XTS code with AES engines against IEEE 1619 vectors, including ciphertext stealing, and `mkv::raw::Xts`: XTS built from ECB of each key half for every size from 16 to 80 bytes and longer units, several units per call against one call per unit, in place, equal key halves, rejection and implementation selection |
| `tests/ecb_test.cpp` | The block batches and inverse cipher with AES engines against NIST SP 800-38A, and `mkv::raw::Ecb`: TCVN vector, every block count up to 70 against single blocks, rejection and implementation selection |
| `tests/backend_test.cpp` | Implementation lists, availability and selection, and key size checks of every mode's `create` |
| `tests/secure_zero_test.cpp` | `mkv::secure_zero` |
| `tests/arch/<arch>_test.cpp` | Architecture kernels, compiled only for that architecture |
| `tests/main.cpp`, `tests/support.hpp`, `tests/fixtures.hpp` | The test runner with `--require-cipher` and `--require-ghash`, shared helpers including iteration over every available implementation, and the MKV-128-GCM fixtures |
| `tests/aes.cpp` | A portable AES and its inverse, used only by the tests |
| `tests/aes_engines.hpp` | Cipher engines over that AES with every batch layout the mode code handles |
| `tests/tcvn_vectors.hpp`, `tests/aes_gcm_vectors.hpp`, `tests/wycheproof_aes_gcm.hpp` | The TCVN, NIST and Project Wycheproof test vectors |
| `tests/taint.cpp` | The optional Memcheck probe (see [constant-time checks](#constant-time-checks)), not part of `mkv_tests` |

Tests must stay portable to other test runners, such as Zephyr's Ztest and
a minimal runner for bare-metal microcontrollers. Use only `TEST`, `TEST_F`,
`GTEST_SKIP` and the `EXPECT_` and `ASSERT_` macros for booleans, equality
and comparisons, with `<<` messages. Cover implementations with explicit
loops instead of parameterized or typed tests, and do not use gMock, death
tests or exception assertions. Prefer fixed-size buffers to the heap and
iostreams in test code.

## Build variants

The `portable`, `fast-reject` and `sanitize` presets build the variants
tested in CI. `sanitize` runs the tests under AddressSanitizer and
UndefinedBehaviorSanitizer with GCC or Clang.

The portable-only build leaves out the architecture-specific code, as on
other architectures. Automatic dispatch selects the portable cipher and
GHASH (`portable-mul` on x86-64, AArch64 and WebAssembly), and
`mkv::backend::available` reports the other implementations as
unavailable.

```sh
cmake --preset portable
cmake --build --preset portable --parallel
ctest --preset portable
```

The fast-reject build computes the tag mask separately and generates no
payload keystream until authentication succeeds. The default build instead
takes the tag mask from the same batch as the first payload keystream
blocks (see [shared kernel design](backends.md#shared-kernel-design)),
which speeds up valid packets and adds work to rejecting forgeries.

The command below requires `x86-avx2`, so run it on a host with AVX2.
Under Intel SDE, also pass `--require-cipher x86-gfni` and
`--require-cipher x86-avx512-vbmi`.

```sh
cmake --preset fast-reject
cmake --build --preset fast-reject --parallel
build-fast-reject/mkv_tests --require-cipher x86-avx2
```

### Testing other targets locally

Static test binaries for other architectures run under QEMU user emulation
(`qemu-aarch64`, `qemu-arm`). For Android, use NDK r30 (30.0.16248370), as
CI does, configure with its toolchain file and let CTest use the emulator. The `android-arm64` preset does that
with the NDK in `$ANDROID_NDK`; for the other ABIs, override `ANDROID_ABI`
and the emulator, as the `android` CI job does.

```sh
ANDROID_NDK=/path/to/ndk cmake --preset android-arm64
cmake --build --preset android-arm64 --parallel
ctest --preset android-arm64
```

To run the same static arm64-v8a binaries on an attached Android device,
push them with `adb`. `taskset` pins the run to one CPU; CPU numbering and
core types differ between phones.

```sh
adb push build-android-arm64/mkv_tests /data/local/tmp/mkv_tests
adb shell /data/local/tmp/mkv_tests --require-cipher arm64-neon \
  --require-ghash arm64-pmull
```

On a phone with SHA3, such as one with Armv9 cores, also pass
`--require-cipher arm64-neon-sha3`.

A static build from a Linux AArch64 GCC cross compiler, as in the
`cross` CI job, also runs on Android this way, which measures GCC's code
on the phone.

For WebAssembly, configure through `emcmake`, which adds Emscripten's
toolchain file. CTest runs the tests with Node.js. The `wasm-relaxed` and
`wasm-scalar` presets build the other two variants below.

```sh
emcmake cmake --preset wasm
cmake --build --preset wasm --parallel
ctest --preset wasm
```

WebAssembly has no runtime feature detection: a module that uses an
instruction set fails to load on an engine without it. The build therefore
chooses the instruction set. By default it uses SIMD128, which Chrome 91,
Firefox 89, Safari 16.4 and Node.js 16.4 and later support. Set
`MKV_WASM_SIMD128=OFF` for a portable build that loads everywhere, or
`MKV_WASM_RELAXED_SIMD=ON` to also use relaxed SIMD, which Chrome 114,
Firefox 146 and Node.js 22 support, but not Safari. To serve every browser, build
twice and pick the module in JavaScript, for example with
[wasm-feature-detect](https://github.com/GoogleChromeLabs/wasm-feature-detect).

## Fuzzing

Two differential libFuzzer targets read the same input layout
(`fuzz/fuzz_input.hpp`): a key, a nonce, and bytes choosing the AAD, a
message of up to 4,200 bytes and the buffer alignment, so that SIMD batch
and tail sizes are reached early. Each checks every implementation
available on the machine against the portable one:

- `fuzz/gcm_fuzz.cpp` (`gcm`): sealing matches the portable
  implementation, opening recovers the message, a single flipped bit in
  the tag or ciphertext is rejected without writing output, in-place calls
  match, and `seal_many` and `open_many` match separate calls. GMAC of the
  message matches GCM's tag with the message as AAD and rejects a flipped
  tag bit.
- `fuzz/blocks_fuzz.cpp` (`blocks`): raw CTR matches the portable
  keystream, which GCM's ciphertext fixes, from a start counter chosen by
  the input, in place and split across two calls; half of those counters
  lie within 32 blocks of the last valid start, so CTR must also reject
  exactly the runs that would pass counter 2^32 - 1. ECB of the message's
  whole blocks matches the portable cipher and decrypts back, partial
  blocks are rejected without writing, and portable ECB of GCM's first
  counter blocks gives GCM's keystream. XTS of the message, with a second
  key half derived from the key and nonce, matches XTS built from portable
  ECB and decrypts back; messages under a block and equal key halves are
  rejected, and `encrypt_units` matches one call per unit, with unit sizes
  and first unit numbers near 2^64 chosen by the input.

The block modes have their own target because each input runs every
implementation: alone, they run about 3.7 times as many inputs per second
as with GCM's checks.

Building them requires Clang; they also instrument the library with
AddressSanitizer and UndefinedBehaviorSanitizer. `fuzz/run.sh` runs them
from their seed corpora in `fuzz/corpus/<target>`, with libFuzzer's fork
mode on every CPU, and keeps new inputs in `build-fuzz/fuzz-corpus` and
failing ones in `build-fuzz/fuzz-artifacts`:

```sh
cmake --preset fuzz
cmake --build --preset fuzz --parallel
fuzz/run.sh -t 300 build-fuzz            # both targets, 5 minutes each
fuzz/run.sh -t 300 build-fuzz blocks     # one target
fuzz/run.sh --replay build-fuzz          # the seed and working corpora once
SDE=/opt/intel-sde/sde64 fuzz/run.sh --sde build-fuzz
```

`--sde` replays the corpora under Intel SDE's Sapphire Rapids model, which
covers GFNI, AVX-512 VBMI and VPCLMULQDQ on machines without them; fuzzing
under SDE manages only about one input per second, so it only replays. Set
`MKV_FUZZ_REQUIRE` to backend names separated by spaces, such as
`"arm64-neon-sha3 arm64-pmull"`, to fail when one of them is unavailable
instead of skipping it. A failing input can be replayed by passing its file
to the fuzzer. `--merge` adds the working inputs that reach new coverage
edges to the seed corpus; add inputs that found bugs there too.

The unit test builds also replay the seed corpora without libFuzzer, as
the `fuzz_gcm_corpus` and `fuzz_blocks_corpus` tests, so every `ctest` run,
with every compiler and emulator in CI, checks them in seconds. With
`-DMKV_SDE=/path/to/sde64` on x86-64, `ctest -L '^sde$'` also runs the
unit tests under SDE (about 20 seconds), and `ctest -L sde-corpus` the
corpus replays (about a minute); `-L` takes a regular expression, so a
plain `-L sde` runs both. The `release` preset takes the path from `SDE`
when configuring, leaves both out of `ctest --preset release`, and
`ctest --preset sde` runs the unit tests under SDE:

```sh
SDE=/opt/intel-sde/sde64 cmake --preset release
cmake --build --preset release --parallel
ctest --preset sde
```

How much to fuzz:

- For every change, `ctest` on the build configurations it affects (with
  `-L '^sde$'` for x86 SIMD code) replays the corpora. Planted bugs in this
  project were caught there, not by longer runs.
- When a kernel or a mode's logic changes, fuzz the affected target for a
  few minutes with `fuzz/run.sh`, and replay under SDE if x86 SIMD code
  changed. This need not hold up a commit.
- CI fuzzes each target for 150 seconds on x86-64 and AArch64 runners at
  every push, and keeps each architecture's working corpora in the Actions
  cache, so coverage builds up across runs.

The library's comparisons are traced for the fuzzer, except in the
functions listed in `fuzz/coverage_ignorelist.txt`. The portable S-box
arithmetic is constant-time, so tracing its loops gave no feedback and took
80% of the time. The portable cipher is also checked with the portable
GHASH only, since it dominates the run time. Together these made the
fuzzer 14 times faster.

## Backend validation

The block cipher and the modes are tested separately:

- **The cipher.** The S-box is checked against the specification's table,
  and the MKV-128 key schedule and block function against TCVN
  14263:2024, including every round key.
- **The mode code.** GCM is checked against 168 NIST CAVP AES-GCM vectors
  and the 197 Project Wycheproof AES-GCM tests with 96-bit IVs and 128-bit
  tags; CTR, ECB and XTS against NIST SP 800-38A and IEEE 1619 vectors.
  The tests run the mode code with AES engines that also exercise its CTR
  batching and fast open paths, so mode bugs show up independently of
  MKV-128.
- **MKV-128-GCM.** Synthetic fixtures generated independently of this code
  cover the AEAD results, counter carries, unaligned buffers, batch
  boundaries, invalid lengths and rejection of altered ciphertext and tags.
  The tests check that successful in-place opening recovers the plaintext
  and that failed authentication leaves the output untouched.

The x86 baseline and SSSE3 code also ran under QEMU, and GFNI and VBMI
under
[Intel SDE](https://www.intel.com/content/www/us/en/download/684897/intel-software-development-emulator.html).
The AArch64 code ran on a Pixel 5a (Cortex-A76 and A55), an Oppo Find X8
(Cortex-X925, X4 and A720, with SHA3) and under QEMU.

The unit tests run every implementation listed by
`mkv::backend::ciphers()` and `mkv::backend::ghashes()` that the machine
supports. Use `--require-cipher` or `--require-ghash` to fail the run when a
named implementation is unavailable. For example, use a Release build to
test both GFNI and AVX-512 VBMI under Intel SDE.

```sh
sde64 -icx -- build-release/mkv_tests --require-cipher x86-gfni \
  --require-cipher x86-avx512-vbmi
```

### Constant-time checks

The optional Memcheck probe checks key expansion, sealing and `seal_many`
for secret-dependent branches or addresses in backends supported by
Memcheck's CPU emulation. Local SDE trace comparisons also checked
instruction and memory-address sequences across different keys and data on
the GFNI, VBMI and VPCLMUL paths.

Install Valgrind and its headers, then compile the probe against the library
from the default build above. Static linking lets Valgrind run on Linux
systems with stripped loader symbols.

```sh
c++ -O2 -static -std=c++20 -Iinclude tests/taint.cpp build-release/libmkv_crypto.a \
  -o build-release/mkv_taint
valgrind --error-exitcode=1 build-release/mkv_taint
```

The probe checks the instructions exercised on the tested compiler builds.

## Building without CMake

With another build system, compile the sources below as separate C++20
translation units. Expose `include/` publicly and `src/` privately.

| Sources | Use |
|---|---|
| `src/backend.cpp`, `src/secure_zero.cpp`, `src/engine/*.cpp`, `src/gcm/*.cpp`, `src/mkv128/*.cpp`, `src/raw/*.cpp` | Always |
| `src/arch/portable/dispatch.cpp` | Targets without x86, AArch64 or WebAssembly SIMD128 implementations |
| `src/arch/x86/*.cpp` | x86-64 with GCC or Clang, instead of the portable dispatch |
| `src/arch/arm64/*.cpp` | Little-endian AArch64 with GCC or Clang, instead of the portable dispatch |
| `src/arch/wasm/*.cpp` | WebAssembly with SIMD128, instead of the portable dispatch |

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

For AArch64, use `-march=armv8-a` for every source file except
`src/arch/arm64/pmull.cpp`, which needs `-march=armv8-a+aes`, and
`src/arch/arm64/neon_sha3.cpp`, which needs `-march=armv8.2-a+sha3`.

For WebAssembly with SIMD128, compile every source file with `-msimd128
-fno-vectorize -fno-slp-vectorize`, and add `-mrelaxed-simd` for relaxed
SIMD. Every file may use the instruction set, since the module loads only
where all of it is supported.

For a fast-reject build, define `MKV_GCM_FAST_REJECT` when compiling
`src/gcm/seal_open.cpp`. Do not enable link-time optimization for the x86 or
AArch64 sources, since it could move optional instructions into baseline
code.
