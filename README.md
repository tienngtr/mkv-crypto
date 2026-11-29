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

// The caller initializes the key and allocates nonces. Each seal needs a
// unique nonce under its key.
const mkv::Gcm gcm(key);

// Encrypt a record in place and get the detached tag. AAD is optional.
std::optional<mkv::Gcm::Tag> tag = gcm.seal_in_place(nonce, record, header);

// Verify and decrypt. On failure the record is left untouched.
if (!gcm.open_in_place(nonce, record, *tag, header))
    reject();
```

`mkv::Gcm(key)` picks the fastest implementation for the machine and never
throws. Buffers are `std::span`s of `mkv::Byte`. `seal` and `open` also take
separate input and output spans of equal size, which must be disjoint or
exactly the same buffer. `seal` returns no tag for invalid arguments.
`mkv::Gcm` objects are copyable, immutable after construction and safe to use
from several threads.

To select a specific implementation, for example in tests and benchmarks,
include `<mkv/backend.hpp>` and call `mkv::Gcm::create(key, cipher, ghash)`.
It returns `std::nullopt` when the requested implementation is unavailable.

This is experimental cryptographic software and has had no independent
security audit.

See the [contributor guides](CONTRIBUTING.md) for development workflows.

See [public references](docs/README.md) for the MKV Internet-Draft, the
Math-Net design paper, the Vietnamese standard and the GCM specification.

Project source is available under the [MIT License](LICENSE).
