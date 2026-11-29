# Building and testing

Use CMake 3.20 or later and a C++20-capable GCC or Clang on x86-64 Linux.
Run these commands from the repository root.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Set `CXX=g++` or `CXX=clang++` when configuring a fresh build directory to
select a compiler. The [CI workflow](../../.github/workflows/ci.yml) runs
both compilers and also checks vendored source and installed-package
integration.

## Build variants

Use separate build directories for the scalar-only and fast-reject variants
tested in CI.

```sh
cmake -S . -B build-scalar -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DMKV_GCM_SCALAR_ONLY=ON
cmake --build build-scalar --parallel
ctest --test-dir build-scalar --output-on-failure
```

The fast-reject test run explicitly requires the AVX2 prefix cipher, so run
it on a host with SSSE3, AVX2, and OS support for YMM state.

```sh
cmake -S . -B build-fast -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DMKV_GCM_FAST_REJECT=ON
cmake --build build-fast --parallel
build-fast/mkv_tests --require-cipher avx2-prefix
```

## Backend validation and benchmarks

- [Timing and validation](../../README.md#timing-and-validation) covers test
  coverage, explicitly required backends, Intel SDE, and the Memcheck probe.
- [Benchmark](../../README.md#benchmark) covers the OpenSSL comparison,
  packet timings, and native measurements with explicit cipher and hash
  selections.
