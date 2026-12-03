# MKV Crypto

A standalone, dependency-free C++20 library with optimized implementations
of the MKV-128 block cipher (TCVN 14263:2024) and its modes of operation.

This is experimental cryptographic software and has had no independent
security audit.

## Status

- **Cipher:** MKV-128 with a 256-bit key. 128- and 192-bit keys are not
  supported yet.
- **Authenticated modes:** GCM with a 96-bit nonce and a 128-bit tag, and
  GMAC.
- **Unauthenticated modes** (`mkv::raw`): CTR with GCM's counter blocks,
  ECB and XTS.
- **Implementations:** SIMD kernels for x86-64 and AArch64, chosen at run
  time, and for WebAssembly SIMD128, chosen at build time. Other targets use
  portable C++.

More modes and architectures are planned. See the
[backend guide](docs/development/backends.md) for hardware requirements and
implementation details.

## Use as a library

Use CMake 3.21 or later and a C++20 compiler. x86-64 Linux with GCC or Clang
is the primary tested platform. CI also covers Windows, macOS, Android,
WebAssembly and Linux on other architectures, and the AArch64 code is
tested on two Android phones. Each mode has a header:
`<mkv/gcm.hpp>`, `<mkv/gmac.hpp>`, `<mkv/raw/ctr.hpp>`, `<mkv/raw/ecb.hpp>`
and `<mkv/raw/xts.hpp>`.

Both ways of integrating the library below provide the `mkv::crypto` static
library target, which can also be linked into a shared library.

### As a subdirectory

`add_subdirectory` compiles the sources as part of your project. For example,
put the checkout in `third_party/mkv-crypto` and link your existing target.

```cmake
add_subdirectory(third_party/mkv-crypto)
target_link_libraries(my_app PRIVATE mkv::crypto)
```

Set `MKV_INSTALL=ON` in the parent project to enable install rules for
the vendored library.

### As an installed package

Build and install to a prefix of your choice.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build --parallel
cmake --install build --prefix /path/to/prefix
```

Configure your consuming project with `-DCMAKE_PREFIX_PATH=/path/to/prefix`
and use the installed target.

```cmake
find_package(mkv_crypto 0.1 CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE mkv::crypto)
```

See the build guide for [portable-only and fast-reject builds](docs/development/build-and-test.md#build-variants)
and [compiler flags for other build systems](docs/development/build-and-test.md#building-without-cmake).

## Usage

### GCM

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

- `mkv::Gcm(key)` picks the fastest implementation for the machine and
  never throws.
- Buffers are `std::span`s of `mkv::Byte`. `seal` and `open` also take
  separate input and output spans of equal size, which must be disjoint or
  exactly the same buffer.
- `seal` returns no tag for invalid arguments.
- `mkv::Gcm` objects are copyable, immutable after construction and safe to
  use from several threads.

Keys, nonces and tags are fixed-size spans, so they can come from an array
or straight from a larger buffer, such as a record laid out as nonce,
ciphertext and tag:

```cpp
auto r = std::span(record);
auto tag = gcm.seal_in_place(r.first<12>(), r.subspan(12, size), header);
// ... later, with the tag stored after the ciphertext:
if (!gcm.open_in_place(r.first<12>(), r.subspan(12, size), r.last<16>(), header))
    reject();
```

### Keys of run-time size

A key whose size is known only at run time, such as one read from a file or
derived into a vector, goes to `create`, which every mode has. It returns
`std::nullopt` for a size the cipher does not support; only 32-byte keys
so far.

```cpp
std::optional<mkv::Gcm> gcm = mkv::Gcm::create(key_bytes);
mkv::secure_zero(key_bytes);  // from <mkv/secure_zero.hpp>
```

The library wipes its own copies of keys and data; `mkv::secure_zero`
erases the caller's in a way the compiler does not optimize away.

### Many short packets

To process many short packets, pass them to `seal_many` or `open_many` in
one call. Packets of a few hundred bytes or less then share SIMD batches,
which made 64-byte packets about three times faster in tests. Each request
receives its own result, and `open_many` writes no plaintext for a packet
whose tag fails.

```cpp
std::vector<mkv::Gcm::OpenRequest> requests;
for (auto& packet : packets)
    requests.push_back({packet.nonce, packet.body, packet.tag, packet.body, packet.header});
gcm.open_many(requests);
for (std::size_t i = 0; i < requests.size(); ++i)
    if (!requests[i].authentic)
        drop(packets[i]);
```

### GMAC

To authenticate data without encrypting it, use GMAC. Its tag equals the
GCM tag of an empty plaintext with the data as AAD, and it needs a unique
nonce per tag just like GCM.

```cpp
#include <mkv/gmac.hpp>

const mkv::Gmac gmac(key);
mkv::Gmac::Tag tag = gmac.compute(nonce, message);
if (!gmac.verify(nonce, message, tag))
    reject();
```

### Unauthenticated modes

The modes in `mkv::raw` are for protocols that authenticate separately.

**CTR** XORs the keystream of a 96-bit nonce and a 32-bit block
counter into the data. It rejects data that would need a counter past
2^32 - 1 instead of wrapping. A call can continue a message on a block
boundary by advancing the counter.

```cpp
#include <mkv/raw/ctr.hpp>

const mkv::raw::Ctr ctr(key);
if (!ctr.apply_keystream_in_place(nonce, counter, data))
    fail();
```

**ECB** applies the block cipher to each 16-byte block on its own, so equal
plaintext blocks give equal ciphertext. It is a building block for other
constructions, not a way to encrypt data. It rejects sizes that are not a
multiple of 16 bytes.

```cpp
#include <mkv/raw/ecb.hpp>

const mkv::raw::Ecb ecb(key);
if (!ecb.encrypt_in_place(blocks) || !ecb.decrypt_in_place(blocks))
    fail();
```

**XTS** (IEEE 1619) encrypts storage in fixed data units, such as disk
sectors, to the same size.

- The key is 64 bytes (`mkv::raw::Xts::Key512`): the data key followed by
  the tweak key. NIST SP 800-38E forbids equal halves, and a constructor
  could not report them, so XTS has only `create`.
- Each unit takes a tweak, usually its number. Units of 16 bytes to 2^20
  blocks are accepted; those that are not a multiple of 16 bytes use
  ciphertext stealing.
- XTS shows which 16-byte blocks of a unit changed between writes, and lets
  an attacker restore older blocks undetected.

```cpp
#include <mkv/raw/xts.hpp>

const auto xts = mkv::raw::Xts::create(key);
if (!xts || !xts->encrypt_in_place(mkv::raw::Xts::data_unit_tweak(sector), data))
    fail();
```

For a request of consecutive sectors, `encrypt_units(first_sector,
sector_size, in, out)` does the same as one call per sector, numbered from
`first_sector`, and is faster for short sectors: it encrypts the sectors'
tweaks together and runs the cipher's batches across sector boundaries.

### Choosing an implementation

To select a specific implementation, for example in tests and benchmarks,
include `<mkv/backend.hpp>` and call the mode's `create`, such as
`mkv::Gcm::create(key, cipher, ghash)`. It returns `std::nullopt` when the
requested implementation is unavailable or the key has another size.

## Documentation

- [Contributor guides](CONTRIBUTING.md): building, testing, conventions,
  backends and performance work.
- [Public references](docs/README.md): the MKV Internet-Draft, the design
  paper, the Vietnamese standard and the GCM specification.

## License

The project is available under the [MIT License](LICENSE). Two kinds of
third-party material keep their own terms:

- the Project Wycheproof test vectors in `tests/wycheproof_aes_gcm.hpp`,
  under the Apache License 2.0;
- the MKV Internet-Draft in `docs/`, under the IETF Trust's terms.

Every file states its copyright and license in
[REUSE](https://reuse.software/) format, and [`LICENSES/`](LICENSES/) holds
the license texts.
