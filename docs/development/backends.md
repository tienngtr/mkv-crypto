# Backends

## Source layout

| Directory | Contents |
|---|---|
| `include/mkv/` | Public headers: shared types, one header per mode, and `backend.hpp` for choosing implementations explicitly |
| `src/mkv128/` | MKV-128 S-box arithmetic, key schedule and portable block functions shared by every mode |
| `src/gcm/` | The GCM mode, including CTR batching and the fast open path, its key context and cipher engine interface (`state.hpp`), and portable GHASH |
| `src/arch/dispatch.hpp` | The interface each architecture implements: available implementations, runtime detection and key context setup |
| `src/arch/portable/` | Dispatch for builds without architecture-specific code |
| `src/arch/x86/` | x86-64 kernels, runtime detection and their description as cipher engines |
| `src/common/` | Compiler-specific primitives with portable fallbacks |

Code outside `src/arch/` must stay portable C++20. It must not use intrinsics,
inline assembly or compiler builtins except through `src/common/compiler.hpp`.

### Adding an architecture

1. Add `backend::Cipher` and `backend::Ghash` enumerators with an architecture
   prefix, and names for them in `src/backend.cpp`.
2. Implement `src/arch/dispatch.hpp` in `src/arch/<arch>/dispatch.cpp`.
   `setup_cipher` fills the key schedule and the `detail::CipherEngine`:
   the block function, CTR batches with their widths, an optional per-nonce
   prefix and an optional fast open path. `setup_ghash` fills `ghash` and
   any extra powers of H. Use compile-time detection where the platform has
   no runtime feature detection.
3. Select the sources and per-file compiler flags for the target in
   `CMakeLists.txt`, falling back to `src/arch/portable/` otherwise.
4. Add `tests/arch/<arch>_test.cpp` for direct kernel checks, compiled only
   for that architecture, and add a CI job that runs the tests on it.

The GCM code reaches the cipher only through the engine, so the architecture
code holds no mode logic. The tests run the same GCM code with AES engines
against NIST vectors. The `mkv::Gcm` key context must fit in its fixed
storage, which a `static_assert` in `src/gcm/gcm.cpp` checks.

### Adding a mode

Add a public header under `include/mkv/` and the mode under `src/<mode>/`,
built on `src/mkv128/`. The SIMD CTR kernels take a 96-bit IV and a 32-bit
big-endian counter (the GCM `inc32` layout). A mode with another counter or
block layout needs its own kernel entry points in each architecture.

## x86-64 implementations

| Implementation | Minimum hardware | Details |
|---|---|---|
| `Cipher::portable`, `Ghash::portable` | Any target | Masked GF(16) S-box arithmetic and two-limb bit-serial GHASH |
| `Cipher::x86_ssse3` | SSSE3 | Single-block and 16-block CTR kernels with register shuffles and prefix caching for batches |
| `Cipher::x86_avx2` | SSSE3, AVX2, OS support for YMM state | 32-block CTR kernel, with SSSE3 for short packets and tails |
| `Cipher::x86_avx2_prefix` | Same as `Cipher::x86_avx2` | Adds shared word transformations for the fixed 96-bit counter prefix |
| `Cipher::x86_gfni` | SSSE3, AVX2, GFNI, OS support for YMM state | 32-block cached CTR using GFNI for the S-box and MixWords |
| `Cipher::x86_avx512_vbmi` | SSSE3, AVX2, GFNI, AVX-512F, AVX-512BW, AVX-512VBMI, OS support for ZMM and opmask state | 64-block cached CTR with the S-box held in four registers and GFNI for MixWords. Smaller batches use the GFNI and SSSE3 kernels |
| `Ghash::x86_pclmul` | SSSE3, PCLMULQDQ | Eight-block folding for long updates and four-block folding for shorter ones |
| `Ghash::x86_vpclmul` | AVX2, VPCLMULQDQ, PCLMULQDQ, SSSE3, OS support for YMM state | Two parallel 128-bit lanes for four-block folding. Short updates use the PCLMULQDQ backend |

The x86 implementations need a GNU-style compiler driver (GCC or Clang).
Other compilers, such as MSVC, build the portable implementations.

Cipher and GHASH implementations dispatch independently. Automatic selection
prefers `Cipher::x86_avx2_prefix` and `Ghash::x86_vpclmul` when available.
GFNI and AVX-512 VBMI can be selected explicitly. The measurements so far
and the case for selecting them automatically are in
[performance work](performance.md#open-directions).

A cached CTR batch reuses three nonce-dependent word transformations in its
first round pair and one in its second. Full batches XOR data while writing
blocks out of the SIMD registers. Sealing can compute the tag mask from a
spare counter lane. Opening verifies the full tag before writing any plaintext.
For the AVX2 prefix, GFNI and AVX-512 VBMI ciphers, opens of at least half a
batch (256 or 512 bytes) compute the tag mask and the first 31 or 63 payload
keystream blocks in one batch in the default build. This speeds up valid
packets and adds work to rejection. The fast-reject variant computes
the tag mask separately and generates payload keystream after authentication
succeeds. All backends use one caller thread. To enable fast rejection, see
[Build variants](build-and-test.md#build-variants).

## Timing properties

The MKV-128 paths use fixed-work arithmetic or register shuffles. Secret values
select bytes within registers and never address tables in memory. GHASH
uses fixed-work masks or carryless multiplication. Tag verification checks
all 16 bytes before branching on authentication success. The portable code
relies on `value_barrier` in `src/common/compiler.hpp` to keep compilers from
turning masks back into branches. Its fallback for compilers without GNU
inline assembly uses a volatile copy, so check the generated code when
adding such a compiler.
