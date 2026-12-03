# Backends

## Source layout

| Directory | Contents |
|---|---|
| `include/mkv/` | Public headers: shared types, one header per mode, and `backend.hpp` for choosing implementations explicitly |
| `src/mkv128/` | MKV-128 S-box arithmetic, key schedule and portable block functions shared by every mode, and the portable inverse cipher |
| `src/engine/` | The interface between the modes and the kernels (`engine.hpp`: CTR batches and their plan, wide-key and lane batches, and for modes of independent blocks the block batches and the inverse cipher), key setup for any cipher implementation (`setup.cpp`), CTR over an engine from any counter, packing several nonces into lane batches, and the portable cipher's engine (`portable.cpp`) |
| `src/gcm/` | The GCM mode: the public class (`gcm.cpp`), its key context (`state.hpp`), single packets (`seal_open.cpp`), several packets (`many.cpp`) and portable GHASH, and GMAC (`gmac.cpp`), which shares the key context |
| `src/raw/` | Unauthenticated modes (`mkv::raw`): CTR, ECB, and XTS (`xts.hpp` holds the mode code, which the tests also run with AES) |
| `src/arch/dispatch.hpp` | The interface each architecture implements: available implementations, runtime detection, and filling a key schedule and engine or GHASH powers |
| `src/arch/prefix_planes.hpp` | The cached-prefix CTR kernel, shared by the SIMD backends of every architecture through an Ops object per backend |
| `src/arch/block_planes.hpp` | The batches of independent blocks for ECB and XTS, encryption and decryption, built on the same Ops and round functions |
| `src/arch/inverse_sbox.hpp` | The inverse S-box tables, and an inverse S-box from 16-entry table lookups for SSSE3; AVX2, NEON and SIMD128 have their own with the tricks of their forward S-boxes |
| `src/arch/portable/` | Dispatch for builds without architecture-specific code |
| `src/arch/x86/` | x86-64 kernels, runtime detection and their description as cipher engines |
| `src/arch/wasm/` | WebAssembly SIMD128 kernels and their description as a cipher engine, and the SIMD128 GHASH, chosen at build time |
| `src/arch/arm64/` | AArch64 kernels (the NEON kernels in `neon_kernels.inc`, compiled once for baseline Armv8-A and once with SHA3), runtime detection and their description as cipher engines |
| `src/backend.cpp`, `src/secure_zero.cpp` | Implementation names and lists for `<mkv/backend.hpp>`, and the public `mkv::secure_zero` |
| `src/common/` | Compiler-specific primitives with portable fallbacks, byte helpers shared by the modes (buffer overlap checks and constant-time tag comparison), and the opaque storage of the public classes' key contexts |

Code outside `src/arch/` must stay portable C++20. It must not use intrinsics,
inline assembly or compiler builtins except through `src/common/compiler.hpp`.

### Adding an architecture

1. Add `backend::Cipher` and `backend::Ghash` enumerators with an architecture
   prefix, and names for them in `src/backend.cpp`.
2. Implement `src/arch/dispatch.hpp` in `src/arch/<arch>/dispatch.cpp`.
   A SIMD backend gets the CTR kernel by implementing the `PlaneOps`
   concept in `src/arch/prefix_planes.hpp`, mainly its S-box and LFSR
   step; `src/arch/arm64/neon_kernels.inc` is the smallest example. The
   same Ops give the batch of independent blocks in
   `src/arch/block_planes.hpp`, and with an inverse S-box
   (`inverse_substitute`) its inverse; `block_batches` returns both.
   `setup_cipher` fills the key schedule and the `detail::CipherEngine`:
   the block function, CTR batches with their widths, an optional per-nonce
   prefix, optional wide-key and lane batches, and whether opening takes the
   tag mask from a wide batch (fast open). `setup_ghash`
   fills any extra powers of H and returns the GHASH function. Use
   compile-time detection where the platform has no runtime feature
   detection.
3. Select the sources and per-file compiler flags for the target in
   `CMakeLists.txt`, falling back to `src/arch/portable/` otherwise.
4. Add `tests/arch/<arch>_test.cpp` for direct kernel checks, compiled only
   for that architecture (`tests/CMakeLists.txt`), and add a CI job that
   runs the tests on it, with a preset in `CMakePresets.json` if it needs
   a toolchain or emulator.

The modes reach the cipher only through the engine, so the architecture
code holds no mode logic and does not depend on any mode's key context. The
tests run the same mode code with AES engines against NIST vectors. The
`mkv::Gcm` key context must fit in its fixed storage, which a
`static_assert` in `src/gcm/gcm.cpp` checks.

### Adding a mode

Add a public header under `include/mkv/` and the mode under `src/<mode>/`
(or `src/raw/` for an unauthenticated mode), built on the engine:

- `detail::setup_cipher` expands the key for the chosen cipher,
  `detail::arch::choose` resolves `automatic` and checks availability for
  the mode's `create`, and `detail::ctr` computes keystream from any
  counter.
- Modes of independent blocks, such as ECB and XTS, use
  `detail::setup_block_cipher`, `encrypt_blocks` and `decrypt_blocks`
  instead. Their `BlockCipherState` holds a batch function for independent
  blocks and the inverse cipher besides the engine; it is separate so that
  the key contexts of GCM and CTR keep their sizes. The SIMD inverse
  batches and inverse single blocks use the forward schedule; the portable
  inverse cipher keeps its own.
- Keep the key context in the public class's fixed storage with
  `src/common/storage.hpp`.
- The SIMD CTR kernels take a 96-bit IV and a 32-bit big-endian counter
  (the GCM `inc32` layout). A mode with another counter or block layout
  needs its own kernel entry points in each architecture.

## Portable implementations

Every build has these. Portable-only builds and targets without SIMD
kernels use them automatically.

| Implementation | Used automatically | Details |
|---|---|---|
| `Cipher::portable` | When no SIMD cipher is available | Bitsliced GF(16) S-box arithmetic on 32-bit words, with a two-block CTR batch on 64-bit words and a four-block batch that keeps 64 bytes in bitsliced planes for every round |
| `Ghash::portable` | On targets other than x86-64, AArch64 and WebAssembly | Two-limb bit-serial GHASH with masks |
| `Ghash::portable_mul` | Without carryless multiplication on x86-64 and AArch64, and in every WebAssembly build | 64-bit integer multiplications on operands split into every fourth bit (after BearSSL's `ghash_ctmul64`): six carryless 64-bit products per block, each from 16 integer multiplications, bit reversal for the high halves, and one reduction per four blocks with H^1..H^4 in the key. Other targets never choose it automatically, because it is constant-time only where integer multiplication takes the same time for every operand (see [timing properties](#timing-properties)) |

## x86-64 implementations

| Implementation | Minimum hardware | Details |
|---|---|---|
| `Cipher::x86_ssse3` | SSSE3 | Single-block and 16-block cached CTR kernels with register shuffles |
| `Cipher::x86_avx2` | SSSE3, AVX2, OS support for YMM state | 32-block cached CTR kernel, with 4- and 6-block kernels for short runs and SSSE3 single blocks for tails |
| `Cipher::x86_gfni` | SSSE3, AVX2, GFNI, OS support for YMM state | 32-block cached CTR using GFNI for the S-box and the LFSR step |
| `Cipher::x86_avx512_vbmi` | SSSE3, AVX2, GFNI, AVX-512F, AVX-512BW, AVX-512VBMI, OS support for ZMM and opmask state | 64-block cached CTR with the S-box held in four registers and GFNI for the LFSR step |
| `Ghash::x86_pclmul` | SSSE3, PCLMULQDQ | Byte-reflected values with H * x^-1 stored, Karatsuba products and one two-multiply reduction per group of up to eight blocks, with H^1..H^8 in the key |
| `Ghash::x86_vpclmul` | AVX2, VPCLMULQDQ, PCLMULQDQ, SSSE3, OS support for YMM state | The same with two blocks per 256-bit multiply. Single blocks use the PCLMULQDQ backend |

The x86 implementations build with GCC, Clang, MSVC and clang-cl:

- GCC and Clang give each kernel file its instruction set with `-m`
  options; clang-cl takes the same options after `/clang:`.
- MSVC compiles intrinsics without options, so the SSSE3 and PCLMULQDQ
  files need none. The AVX2, GFNI and VPCLMULQDQ files use `/arch:AVX2` and
  the VBMI file `/arch:AVX512`, so that their 128-bit operations get VEX
  encodings instead of paying SSE-AVX transitions.
- MSVC has no operators on vector types, which
  `src/arch/x86/vector_operators.hpp` supplies as static functions, so
  every file keeps a copy built with its own options. It also has no inline
  assembly, so its kernels go without the empty statements that keep the
  S-box tables in registers.
- Runtime detection uses `__builtin_cpu_supports` with GCC and Clang, and
  `__cpuid` and XGETBV with MSVC and clang-cl, which count AVX and AVX-512
  only when the operating system saves their registers.

Cipher and GHASH implementations dispatch independently. On x86-64,
automatic selection prefers `Cipher::x86_avx512_vbmi`, then
`Cipher::x86_gfni`, then `Cipher::x86_avx2`, and `Ghash::x86_vpclmul` when
available. Like Linux, it skips the 512-bit VBMI code on Intel CPUs that
lower their clock for it: Skylake-X (with Cascade Lake and Cooper Lake),
Ice Lake and Tiger Lake. The GFNI cipher uses 256-bit registers, so those
CPUs select it when they have GFNI, as Linux keeps 256-bit VAES there.

## AArch64 implementations

| Implementation | Minimum hardware | Details |
|---|---|---|
| `Cipher::arm64_neon` | Any AArch64 processor (Advanced SIMD is part of the baseline) | Single-block and 16-block cached CTR kernels. The S-box uses one- and two-register TBL lookups and a TBX for the zero cases, in nine table registers |
| `Cipher::arm64_neon_sha3` | FEAT_SHA3, detected at runtime (Armv9 cores such as the Cortex-A720, X4 and X925, and Apple M1 and later) | The same kernels built with EOR3: three-way XORs in the LFSR steps, and XWords merged with the next round key. 6 to 9% fewer cycles than `arm64_neon` on the same core |
| `Ghash::arm64_pmull` | PMULL (FEAT_PMULL), detected at runtime | Bit-reversed values (one RBIT), Karatsuba products and one two-multiply reduction per group of up to eight blocks, with H^1..H^8 in the key |

The AArch64 implementations need a GNU-style compiler driver (GCC or Clang)
and a little-endian target. They are selected automatically. PMULL detection
uses `getauxval` on Linux and Android and `IsProcessorFeaturePresent` on
Windows. Every Apple AArch64 processor has it. SHA3 detection uses
`getauxval`, `sysctlbyname("hw.optional.armv8_2_sha3")` on macOS, and
`IsProcessorFeaturePresent` on Windows where the SDK defines the SHA3
feature. Builds for 32-bit Arm use the portable implementations.

## WebAssembly implementations

| Implementation | Minimum hardware | Details |
|---|---|---|
| `Cipher::wasm_simd128` | An engine with SIMD128, chosen at build time (`MKV_WASM_SIMD128`, on by default) | The NEON kernels on `i8x16.swizzle`, which returns zero past its 16-byte table like TBL. The exp tables span one period with an unsigned minimum as the reduction mod 15, since a 32-byte table takes two swizzles, and the zero cases take two swizzles of 16-byte tables. Single blocks, 2- and 3-block kernels in the single-block layout for short runs, and the 16-block cached CTR kernel |
| `Ghash::wasm_simd128` | The same; only when the caller selects it | The integer products of `portable_mul` on 16-bit pieces with `i32x4.dot_i16x8_s` (PMADDWD on x86-64): groups of eight blocks with one 16-bit lane per block and its power of H, three Karatsuba levels (27 products of 16-bit pieces, each 16 dot products of the four sets of every fourth bit), and one reduction per group, with H^1..H^8 in the key. Final runs of five to seven blocks take a group padded with zero blocks, and runs of up to four blocks `portable_mul` |

Emscripten builds use `src/arch/wasm/` with SIMD128 unless
`MKV_WASM_SIMD128=OFF`. WebAssembly has no runtime feature detection: an
engine rejects the whole module if any function uses an instruction it
lacks. So the build decides, and every file of the library is compiled
with SIMD128.

- `Ghash::portable_mul` uses SIMD128 only for byte swaps and bit
  reversals, which WebAssembly has no scalar instructions for. With the
  SIMD128 cipher, it made 1,200-byte packets 2.0 times faster than the
  bit-serial GHASH under V8 on x86-64 and 1.4 times faster on a Pixel 5a.
- Every WebAssembly build uses `Ghash::portable_mul` by default.
  `Ghash::wasm_simd128` is 2.4 times faster per block on long runs under
  V8 and SpiderMonkey on x86-64, but on phones it ranged from 15% faster
  to 50–100% slower depending on the core, which a module cannot detect.
  Select it with `Gcm::create` for code that runs on desktops.
- Auto-vectorization is off, because V8 expands the 64-bit vector
  multiplications it produced.
- `MKV_WASM_RELAXED_SIMD=ON` adds relaxed SIMD: the S-box lookups whose
  indices are below 16 or at least 0x80 use `i8x16.relaxed_swizzle`, which
  V8 compiles to a single PSHUFB on x86-64 instead of a saturating add and
  a PSHUFB.
- The kernels load their tables and constants through a pointer the
  compiler cannot see through. As `v128.const` values, V8 rebuilds each
  constant from immediates at every use on x86-64 instead of spilling it to
  the stack.

## Shared kernel design

- **Cached CTR batches.** A batch reuses three nonce-dependent word
  transformations in its first round and one in its second (counter-mode
  caching; see [reading the code](reading-the-code.md#techniques-by-name)).
  Full batches XOR data while writing blocks out of the SIMD registers.
- **Wide keys.** Batches of every SIMD cipher use round keys with each byte
  replicated to 32 bits, prepared once per packet.
- **Short runs** use kernels of 2 to 6 blocks in the single-block layout,
  whose independent round chains overlap.
- **Plans.** Each engine lists the cost of its batches and single blocks,
  and a plan computed at compile time picks the cheapest mix for every run
  length, including whether the tag mask joins the payload batches.
- **Sealing** can compute the tag mask from a spare counter lane.
- **Opening** verifies the full tag before writing any plaintext. With the
  AVX2, GFNI, AVX-512 VBMI, NEON and WebAssembly SIMD128 ciphers, opens of
  at least half a batch (128, 256 or 512 bytes) compute the tag mask and
  the first 15, 31 or 63 payload keystream blocks in one batch in the
  default build, and shorter opens up to 512 bytes compute the tag mask in
  the same batches as the payload keystream. This speeds up valid packets
  and adds work to rejection. The fast-reject variant computes the tag mask
  separately and generates payload keystream only after authentication
  succeeds; see [build variants](build-and-test.md#build-variants).
- **Threads.** All backends use one caller thread.

## Timing properties

The MKV-128 paths use fixed-work arithmetic or register shuffles. Secret
values select bytes within registers and never address tables in memory.
GHASH uses fixed-work masks or carryless multiplication. Tag verification
checks all 16 bytes before branching on authentication success.

The details per implementation:

- **Portable cipher**, including its inverse: only AND, OR, XOR,
  subtraction, and shifts or rotations by constants, with no comparisons.
- **Portable GHASH** (`Ghash::portable`): relies on `value_barrier` in
  `src/common/compiler.hpp` to keep compilers from turning masks back into
  branches. Its fallback for compilers without GNU inline assembly uses a
  volatile copy, so check the generated code when adding such a compiler.
- **`Ghash::portable_mul`** assumes that 64-bit integer multiplication takes
  the same time for all operands. That holds on x86-64 and AArch64 cores,
  where Intel's DOIT and Arm's DIT lists include it with the addition, XOR
  and register table lookups that the other paths rely on. It also holds on
  RISC-V cores with Zkt, but not on every core. So it is the automatic
  GHASH only where that holds: x86-64 without PCLMULQDQ, AArch64 without
  PMULL (such as the Cortex-A72 of a Raspberry Pi 4), MSVC builds for
  ARM64, portable-only builds for x86-64 and AArch64, and every WebAssembly
  build, since engines compile `i64.mul` to the host's multiplication and
  browsers and Node.js run mainly on x86-64 and AArch64 cores. Other
  targets use it only when the caller selects it.
- **`Ghash::wasm_simd128`** makes the same assumption of
  `i32x4.dot_i16x8_s`, which V8 compiles to PMADDWD on x86-64 and to SMULL,
  SMULL2 and ADDP on AArch64, vector multiplications and an addition from
  the same DOIT and DIT lists. It hashes runs of up to four blocks with
  `portable_mul`.
- **WebAssembly swizzles** compile to PSHUFB on x86-64 and TBL on AArch64,
  so their secret indices select bytes within registers there too.

Callers that target WebAssembly engines on other hosts should select
`Ghash::portable`.
