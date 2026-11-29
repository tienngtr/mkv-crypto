# MKV Crypto

A standalone, dependency-free C++20 library that aims to provide optimized
implementations of the MKV-128 block cipher across many platforms and modes
of operation. It grew out of the libmkvpp benchmarking work.

The goal is to support additional architectures, operating systems and modes
of operation over time.

## Current status

The first supported mode is GCM over MKV-128 with a 256-bit key, a 96-bit
nonce and a 128-bit tag, optimized for x86-64. Other architectures,
platforms and modes are planned but not yet implemented.

Cipher and hash backends are selected independently at runtime. Automatic
selection prefers `Cipher::avx2_prefix` and `Hash::vpclmul` when available.
GFNI and VBMI are opt-in. See the [backend guide](docs/development/backends.md)
for hardware requirements and implementation details.

## Use as a library

Use CMake 3.20 or later, a C++20-capable GCC or Clang, and an x86-64 target.
Linux is currently the only tested platform. The GCM API is in
`<mkv/gcm.hpp>`. Both integration methods provide the `mkv::gcm` static
library target, which can also be linked into a shared library.

`add_subdirectory` compiles the sources as part of your project. For example,
put the checkout in `third_party/mkv-crypto` and link your existing target.

```cmake
add_subdirectory(third_party/mkv-crypto)
target_link_libraries(my_app PRIVATE mkv::gcm)
```

Set `MKV_GCM_INSTALL=ON` in the parent project to enable install rules for
the vendored library.

For an installed package, build and install to a prefix of your choice.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build --parallel
cmake --install build --prefix /path/to/prefix
```

Configure your consuming project with `-DCMAKE_PREFIX_PATH=/path/to/prefix`
and use the installed target.

```cmake
find_package(mkv_gcm 0.1 CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE mkv::gcm)
```

See the build guide for [scalar-only and fast-reject builds](docs/development/build-and-test.md#build-variants)
and [compiler flags for other build systems](docs/development/build-and-test.md#building-without-cmake).

## API example

```cpp
#include <mkv/gcm.hpp>

// key and nonce are initialized by the caller. Each seal needs a unique nonce
// under its key. This example operates in-place on an existing byte buffer.
bool encrypt_record(const mkv::Gcm& gcm, const mkv::Nonce& nonce,
                    mkv::Byte* buffer, std::size_t size, mkv::Tag& tag) {
    return gcm.seal(nonce, nullptr, 0, buffer, buffer, size, tag);
}
```

Construct `mkv::Gcm gcm(key)` to select backends at runtime. You can also pass
a `mkv::Cipher` and `mkv::Hash` explicitly. `mkv::available` checks support
before construction. Pass AAD, if used, identically to `seal` and `open`.
Use disjoint or exactly in-place input/output buffers, and keep the nonce,
AAD and detached tag separate from the output. `open` verifies the full tag
before writing any plaintext. The caller owns nonce allocation.

This is experimental cryptographic software and has had no independent
security audit.

See the [contributor guides](CONTRIBUTING.md) for development workflows.

See [public references](docs/README.md) for the MKV Internet-Draft, the
Math-Net design paper, the Vietnamese standard and the GCM specification.

Project source is available under the [MIT License](LICENSE).
