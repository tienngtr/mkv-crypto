# Performance work

This page records what has been tried on the SIMD kernels, what each change
gained, and what is still open. Read it before starting an optimization, so
that dropped ideas are not tried again without a new reason. Add an entry
for every experiment, including the ones that failed, with the CPU and how
it was measured.

Results keep the backend names of their time. The cached AVX2 backend,
now `x86-avx2`, was called `x86-avx2-prefix` until a separate uncached
`x86-avx2` backend, kept only for comparison, was removed. "AVX2 prefix"
below means the cached kernel.

## Where the time goes

A 1,400-byte packet is 88 payload blocks plus the tag mask. The MKV-128
cipher takes almost all of the time, because its S-boxes and linear layers run in
software and fill the vector ports. GHASH is a small share:

- PCLMULQDQ GHASH over 90 blocks took 188 ns on an i7-8700 (Skylake).
- A whole AVX2 prefix open took 2.57 µs on a Ryzen 7 PRO 6850HS (Zen 3+),
  so GHASH was about 7% of a packet. The two figures come from different
  CPUs, so the share is approximate.
- AVX-512 VBMI packets are about 1.8 times faster than AVX2 prefix ones, so
  GHASH's share is larger there. It has not been measured on its own.
- Since the GHASH rework below, `vpclmul` hashes a packet's 88 blocks in
  about 400 cycles on Zen 3+, about 4% of an AVX2 prefix packet.

Packet medians on the GitHub runner's Xeon 6975P-C (Granite Rapids), with
`x86-pclmul`, from benchmark run 46354219424 at `8ead6ad` and, in
parentheses, run 46313405233 at `c39be03`:

| Cipher | Seal | Open | Reject | Open, fast-reject build |
|---|---|---|---|---|
| `x86-avx512-vbmi` | 1,171 ns (1,254) | 1,172 ns (1,228) | 679 ns (744) | 1,311 ns (1,368) |
| `x86-gfni` | 2,020 ns (2,152) | 2,019 ns (2,082) | 804 ns (873) | 2,171 ns (2,234) |
| `x86-avx2-prefix` | 2,135 ns (2,274) | 2,133 ns (2,212) | 844 ns (913) | 2,283 ns (2,369) |

The gains between the runs come from the seal context reuse and the GHASH
rework. The fast-reject build now rejects forged packets in about 311 ns
for every cipher (379 before). With `x86-vpclmul`, every case is 0.3–0.9%
faster than with `x86-pclmul`; it was about 1% slower before the rework.

On a Pixel 5a (Snapdragon 765G: a Cortex-A76 at 2.4 GHz on CPU 7 and
Cortex-A55 cores on CPU 0 to 5), built with NDK r30 (Clang 21) at `fec0c70`,
with `arm64-pmull`. Packet times are `mkv_microbench` medians on CPU 7;
kernel cycles are `simpleperf` counts of `mkv_kernel_cycles`:

| Cipher | Seal, 1,400 B | Open, 1,400 B | Seal, 64 B | Cycles per block, A76 / A55 |
|---|---|---|---|---|
| `arm64-neon` | 7.89 µs | 7.88 µs | 1.00 µs | `neon-wide` 185 / 482, single block 835 / 938, PMULL 5.9 / 14.6 |
| `portable` | 25.0 µs | 25.0 µs | 2.58 µs | |

Two runs agreed within 0.1%. The same code built with NDK r27c (Clang 18)
sealed 1,400 bytes about 2% faster on the A76 (7.77 µs, 18,513 cycles against
18,940), with `neon-wide` at 181 cycles per block; on the A55 it was slower,
497 cycles per block and 981 for a single block. Earlier `arm64-neon` results
on the A76, before the S-box with 32-entry exp tables: 211 cycles per block
and 9.07 µs per 1,400-byte seal with Clang 18, 200 and 8.66 µs with GCC 16.2
(static glibc), and 209 cycles per block with Clang 23 (static glibc).

On an Oppo Find X8 (MediaTek Dimensity 9400: one Cortex-X925 at 3.6 GHz,
three Cortex-X4 and four Cortex-A720), built with NDK r30 at `fec0c70`, with
`arm64-neon-sha3` and `arm64-pmull`. Packet times are `mkv_microbench`
medians per core. The phone's governor sets the clocks, so the X4 cores ran
1,400-byte packets slower than the A720 cores despite fewer cycles per block;
compare cycles. Short runs on the X925 took up to twice the cycles of long
ones, so its counts are the lowest of five runs of 200,000 calls:

| Core | Seal, 1,400 B | Seal, 64 B | `sha3-wide` | `neon-wide` | Single block (`sha3-block`) | PMULL |
|---|---|---|---|---|---|---|
| Cortex-X925 (CPU 7) | 3.62 µs | 0.52 µs | 68.7 cycles per block | 73.5 | 762 | 4.1 |
| Cortex-X4 (CPU 4) | 9.84 µs | 1.21 µs | 156.8 | 174.0 | 774 | 5.3 |
| Cortex-A720 (CPU 0) | 7.39 µs | 0.94 µs | 150.6 | 165.2 | 747 | 5.5 |

Before the 32-entry exp tables and EOR3, the same cores took 85, 203 and
195 cycles per block and sealed 1,400-byte packets in 4.29, 12.5 and
9.36 µs. The X925 runs about 4.5 simple NEON instructions per cycle, the
X4 and A720 cores 2; all three run one- and two-register TBL and EOR3 at
the full rate, TBL with three registers at half and four at a third, and
two-register TBX at half.

On the macOS runner's Apple M1 (virtual, 3 vCPUs, unpinned), benchmark run
46347872969 at `622b25a`, with `arm64-pmull`. Trials of the same case
varied by up to three times, so the fastest trial is shown next to the
median; use these only to rank backends within the run:

| Cipher | Seal, median (fastest) | Open, median (fastest) | 256 KiB seal, fastest |
|---|---|---|---|
| `arm64-neon` | 4.65 µs (3.89) | 6.54 µs (4.98) | 424 MiB/s |
| `portable` | 832 µs | 1,247 µs | 1.6 MiB/s |
| OpenSSL AES-256-GCM, 1,200 B | 0.46 µs | 0.37 µs | 4.1 GiB/s (median) |

Under WebAssembly on a Ryzen 7 PRO 6850HS (Zen 3+), with V8's optimizing
tier from the start (`node --no-liftoff`, Node.js 26), pinned to one core,
1,200-byte seals with 12 bytes of AAD. Before the SIMD128 backend, every
WebAssembly build used the portable code:

| Build | `portable` GHASH | `portable-mul` GHASH |
|---|---|---|
| Portable cipher | 24.7 µs | 17.4 µs |
| `wasm-simd128` | 14.7 µs | 7.2 µs |
| `wasm-simd128`, relaxed SIMD | 13.6 µs | 6.5 µs |

GHASH is most of a SIMD128 packet: per block, the bit-serial `portable`
GHASH takes about 130 ns and `portable-mul` 34 ns, against 49 ns for the
16-block cipher batch (40 ns with relaxed SIMD). The SIMD128 GHASH added
since (`wasm-simd128`, below) takes 2.4 times less than `portable-mul` on
long runs. In headless Firefox 160,
`wasm-simd128` with `portable-mul` sealed in 7.8 µs (7.2 µs with relaxed
SIMD), against 23.9 µs for the portable cipher.

In Chrome on a Pixel 5a (V8 on AArch64; seals, medians of six trials):

| Build | 1,200 B, `portable` | 1,200 B, `portable-mul` | 16 KiB, `portable` | 16 KiB, `portable-mul` |
|---|---|---|---|---|
| Portable cipher | 52.0 µs | 39.9 µs | 652 µs | 511 µs |
| `wasm-simd128` | 34.4 µs | 24.2 µs | 431 µs | 276 µs |
| `wasm-simd128`, relaxed SIMD | 34.6 µs | 23.4 µs | 428 µs | 277 µs |

Per 16 KiB block, from seal and reject times, the SIMD128 cipher takes
about 136 ns against 355 ns for the portable cipher, and GHASH 281 ns
(`portable`) or 134 ns (`portable-mul`). Relaxed SIMD gains nothing there,
since V8 already compiles swizzle to one TBL on AArch64.

Native code on the same phone (CPU 7) seals 1,200 bytes in 6.7 µs with
`arm64-neon` and `arm64-pmull`, 3.6 times faster than WebAssembly. With
the same `portable-mul` GHASH, native takes 16.1 µs, so WebAssembly is 1.5
times slower, and the GHASH itself is 1.07 times slower (126 against 134 ns
per block). The cipher gap is the S-box: 21 WebAssembly instructions per
vector, which V8 compiles one for one (7 TBL), against 12 NEON
instructions with two-register TBL, TBX and SLI. Kernel calls in Chrome:
a single block 445 ns, 2 and 3 blocks 716 and 1,068 ns, and the 16-block
batch 2,308 ns (5,540 cycles at 2.4 GHz, 346 per block, against 187 for
`neon-wide`). A `simpleperf` profile of the renderer, disassembled from
its memory, shows a round loop of 1,061 instructions for 16 blocks:
about 940 vector instructions, which run at about 1.5 per cycle on the
A76's two SIMD pipes, 13 spills and 13 reloads, and an explicit bounds
check (add, compare, branch) on each of the 32 round-key loads, which V8
emits in Chrome on Android. The bounds checks use the integer pipes, so
removing them would save little.

## Comparison with the design paper

The [design paper](../README.md#design-paper) (Table 6) reports software
results for plain ECB encryption without authentication, in C++ without
SIMD, on one core of an Intel i7-6700 at 3.4 GHz (Skylake). The cycles per
byte for the paper span its base and turbo clocks.

An i7-8700 has the same core design. Its results here come from commit
`7e99115` built with GCC 13.3 (`-O3`), pinned to one core, which ran at
about 4.55 GHz. They are wall-clock medians of 15 trials on 256 KiB buffers,
and two runs agreed within 2%.

| MKV-128/256, one core | Throughput | Cycles per byte |
|---|---|---|
| Paper, lookup tables (secret-indexed memory), ECB | 1,167 Mbit/s | 23–27 |
| Paper, bitsliced, ECB | 233 Mbit/s | 117–137 |
| `portable` (bitsliced), ECB encryption / decryption | 610 / 570 Mbit/s | 60 / 64 |
| `x86-ssse3`, ECB encryption / decryption | 2.2 / 2.1 Gbit/s | 16 / 17 |
| `x86-avx2`, ECB encryption / decryption | 6.2 / 6.0 Gbit/s | 5.8 / 6.1 |
| `x86-avx2` + `x86-pclmul`, GCM, 256 KiB records | 6.4 Gbit/s | 5.7 |
| `x86-avx2` + `x86-pclmul`, GCM, 1,400-byte packets | 5.5 Gbit/s | |
| `x86-ssse3` + `x86-pclmul`, GCM, 256 KiB records | 2.4 Gbit/s | 15 |
| OpenSSL 3.0 AES-256-GCM, 256 KiB records | 40 Gbit/s | |

In ECB, the mode the paper measured:

- The portable code, also bitsliced and constant-time without SIMD, takes
  about half the cycles per byte of the paper's bitsliced code.
- AVX2 takes about a quarter of the cycles per byte of the paper's lookup
  tables.
- A single block takes about 139 ns with SSSE3 or AVX2 (the single-block
  path, also used for GCM tails of up to three blocks and the tag mask), or
  about 40 cycles per byte, slower than the paper's lookup tables.

GCM records of 256 KiB are slightly faster than ECB, because the CTR
batches gain from the fixed nonce prefix, which ECB cannot use. AES-GCM with
the AES instructions remains about 6 times faster.

## Hardware levels

Runtime dispatch picks a backend for each CPU, so every level ships in one
binary. Tuning effort follows how many machines use a level, not how new it
is:

| Level | CPUs that select it | Effort |
|---|---|---|
| AVX2 prefix | Intel Haswell (2013) onward, AMD Zen 1 onward; two words per group on Skylake-derived cores. Selected on CPUs without GFNI: Intel before Ice Lake and 12th gen Core, and AMD Zen 1–3. | Main tuning target |
| GFNI | Intel Ice Lake and 12th gen Core onward, AMD Zen 4 onward. Selected where VBMI is not: Intel 12th–14th gen Core and Core Ultra, Ice Lake and Tiger Lake | Shares the AVX2 kernel; measured on Raptor Lake P- and E-cores |
| AVX-512 VBMI | Intel Ice Lake Xeon and Core 10th gen "G" laptops onward (not 12th gen and later consumer chips), AMD Zen 4 onward. Selected automatically except on Ice Lake and Tiger Lake | Validate on Zen 4, then stop |
| SSSE3 | CPUs before 2013; its single-block path also handles short tails for every backend | Keep correct and constant-time; do not tune the batch |
| AArch64 NEON with SHA3 | Armv9 phones whose cores include the cryptographic extension (Cortex-A510, A710, X2 and later), Apple M1 and later, AWS Graviton 3 and later | Main Arm tuning target; measured on Cortex-X925, X4 and A720 cores |
| AArch64 NEON | Older 64-bit Arm phones (Cortex-A76 and A55 class), Graviton 2, Raspberry Pi 4 and 5 | Measured on Cortex-A76 class big and Cortex-A55 little cores; shares the SHA3 kernels' source |
| WebAssembly SIMD128 | Every current browser and Node.js; chosen when building with Emscripten | The NEON kernels on swizzle; measured under V8 (Node.js 26) and SpiderMonkey (Firefox 160) on Zen 3+ |
| Portable | Everything else: 64-bit RISC-V such as RV64IMAC, s390x, 32-bit Arm and x86, Windows on Arm64, WebAssembly built without SIMD128 | Tuned for 64-bit cores without SIMD; measured on a SiFive U74 (VisionFive 2) with RV64GC builds, whose integer code matches RV64IMAC. Building for Zba and Zbb (`-march=rv64gc_zba_zbb`), which the U74 has, takes ECB of 87 blocks from 140,800 to 129,600 ns to encrypt and from 143,100 to 128,300 to decrypt, and XTS of 4,096 bytes from 411,500 to 369,200 ns, with GCC and no code change: the rotations and and-not of the bitsliced S-box become single instructions |

Make scheduling changes in [`prefix_planes.hpp`](../../src/arch/prefix_planes.hpp),
which the AVX2, GFNI, VBMI and NEON kernels share, rather than in one
backend. Each level should only differ in its S-box, constants and the
number of words it interleaves. Check every change with both GCC and Clang:
they unroll and allocate registers differently (see below).

Real hardware still needed, in order:

1. AMD Zen 4 (Ryzen 7000 or 8000, EPYC 9004, AWS `m7a`): does VBMI still win
   when 512-bit instructions run as two 256-bit halves?
2. Intel Ice Lake (Xeon Scalable 3rd gen, AWS `m6i`): the oldest VBMI CPU.
   Automatic selection keeps AVX2 prefix there, following Linux; measure
   whether VBMI still wins despite the lower clock, and the copy-free S-box
   that llvm-mca favors there.
3. Intel Ice Lake and Tiger Lake: GFNI is now selected there by analogy
   with Raptor Lake and Granite Rapids; measure it against AVX2 prefix.
4. Apple M-series under load, unvirtualized: the SHA3 plan was tuned on
   Cortex-X925, X4 and A720 cores, and the M1 runner is too noisy to rank
   plans.

A cloud VM is enough to rank backends, because the packet benchmark
interleaves them in one run. Sapphire and Emerald Rapids share the Granite
Rapids core design and are a low priority.

## Measuring a change

Use the cheapest tool that can answer the question, then confirm with the
next one:

1. **llvm-mca** ([kernel cycle estimates](benchmarking.md#kernel-cycle-estimates)):
   ranks kernel variants and finds the limiting port or dependency chain, on
   CPUs you do not have. Its absolute numbers are 12–15% low on Zen 3+.
   It predicted no change for the four-word schedule below, which measured
   10% faster on Zen 3+, so do not drop a change on a small predicted
   difference alone.
2. **`mkv_microbench`** ([microbenchmarks](benchmarking.md#microbenchmarks))
   for whole operations: cycles and instructions per packet, key setup or
   batch call, compared between builds with `bench/compare_micro.py`.
3. **`perf stat`** on a host with the instruction set, or `simpleperf stat`
   on an Android phone: measured kernel cycles, without the packet code
   around them. On a Pixel 5a, repeated runs agreed within 0.1 cycles per
   block while packet timings moved by a few percent.
4. **Packet benchmarks** on the host: whole-packet effect. Laptop timings
   swing by up to 10% between runs, so interleave the old and new builds
   and repeat until the order is consistent.
5. **The [Benchmark workflow](benchmarking.md#hosted-runner-benchmarks)**:
   the only real GFNI and AVX-512 VBMI hardware available so far. Two runs
   on the same CPU model differed by 0.5% for unchanged backends. Check
   the CPU model in the artifact's `cpu.txt` before comparing runs.

## What worked

Gains are per 1,400-byte packet unless stated otherwise.

| Change | Gain | Measured on |
|---|---|---|
| Inline the AVX2 CTR kernel: no out-of-line word transformation, word indices fixed at compile time, constants hoisted (`fff23da`) | −0.33 µs | i7-8700 |
| AVX2 S-box from 24 to 19 micro-ops and from 7 to 6 PSHUFB: pre-shifted high-nibble tables, both zero cases in one blend, 13·log a reused for the low half (`fff23da`) | −0.30 µs | i7-8700 |
| LFSR `xtime` as add plus PSHUFB, with its constant folded into the round keys, and two words per round (`fff23da`) | −0.17 µs | i7-8700 |
| Fast open: E(J0) in lane 0 of the first batch, round keys prepared once per packet, full batches XOR straight into the output (`fff23da`) | −0.16 µs; rejection from 0.46 to 0.93 µs | i7-8700 |
| PCLMULQDQ GHASH: bit reversal with two PSHUFB, eight-block aggregation (`fff23da`) | 90 blocks from 265 to 188 ns | i7-8700 |
| GHASH after the Linux kernel's `aes-gcm-avx10-x86_64.S`: byte-reflected values with H * x^-1 stored (no per-block bit reversal), a two-multiply reduction by `0xc2…01`, H^1..H^8 stored in the key (`storage_size` 512 to 576) and one reduction per group of up to eight blocks, including the tail | `vpclmul` 8.4 to 4.6 cycles per block (GCC) and 4.0 (Clang); `pclmul` 9.5 to 7.1. Fastest 1,400-byte packets with `vpclmul` 4–5% faster, and now 3–4% faster than with `pclmul` | Zen 3+ (`perf`) |
| Karatsuba products with the middle-term correction once per reduction, instead of the kernel's schoolbook products | `pclmul` 8.8 to 7.1 cycles per block, `vpclmul` 4.8 to 4.6; llvm-mca predicts 10–20% fewer cycles on Granite Rapids, Ice Lake and Zen 4 too | Zen 3+, llvm-mca |
| PMULL GHASH with H^1..H^8 stored, one reduction per group including the tail, and a two-multiply reduction (the top 64 bits fold into bits 64 to 134, then bits 128 to 191 fold into the low half) | 6.4 to 5.9 cycles per block with Clang 18, 7.0 to 6.4 with GCC; under 0.3% of a packet | Pixel 5a |
| Round-key bytes replicated to 32 bits, so key broadcasts are pure loads (`fff23da`) | −0.04 µs, within noise; kept because it frees the shuffle port | i7-8700 |
| The inlined kernel, wide keys and fast open ported to GFNI and AVX-512 VBMI through [`prefix_planes.hpp`](../../src/arch/prefix_planes.hpp) (`f5a620a`) | GFNI −20% seal, −27% open; VBMI −25% seal, −33% open | Xeon 6975P-C |
| Four words per round phase instead of two, so the serial LFSR chains of different words overlap (`f5a620a`) | AVX2 79 to 71 cycles per block; 1–2% per packet on Granite Rapids | Zen 3+ (`perf`), Xeon 6975P-C |
| Each engine uses only its widest batch: a 32-block AVX2 or GFNI batch, or a 64-block VBMI batch, costs less than the 16-block SSSE3 batch (`f5a620a`) | Short runs and tails no longer take the slower SSSE3 batch | Zen 3+, llvm-mca |
| A NEON backend on the shared kernel, with PMULL GHASH in the PCLMULQDQ layout | 120 times faster than the portable code it replaced | Pixel 5a |
| `MKV_UNROLL` (`clang loop unroll(full)`) on the kernel's fixed loops. Clang kept the round arrays on the stack without it | Required for the NEON numbers here. Clang 23 x86 `avx2-wide` from 68 to 62 cycles per block, against 67 for GCC 16; 1,400-byte packets 2–9% faster than before and 3–5% faster than GCC (interleaved runs) | Pixel 5a, Zen 3+ |
| NEON S-box joins the two result nibbles with SLI instead of pre-shifted tables | Two fewer table registers; part of the 239.8-cycle baseline below | Pixel 5a |
| NEON S-box handles both zero cases with one TBX: log 0 gets separate markers in the two log tables, so h - 0xc0 indexes a 32-byte table of zero-case outputs | 239.8 to 214.0 cycles per block (−11%) | Pixel 5a (`simpleperf`) |
| Two words per round phase on NEON (`Ops::group`) | 214.0 cycles per block with Clang, against 217.9 for one word and 217.3 for four; 203.0 with GCC, against 204.5 and 215.4 | Pixel 5a |
| NEON `SboxRegisters` pins only its three constants in registers and leaves the six tables visible, so the compiler reloads them from read-only memory (load pipes) instead of spilling them | 214.0 to 210.7 cycles per block with Clang 18, 203.0 to 199.5 with GCC 16, unchanged at 208.6 with Clang 23; Clang's register copies per round from 50 to 40 | Pixel 5a |
| Key schedule computes its two derivation chains together: each step's left and right derivations are independent, so `DoubleRound` takes two blocks. x86 runs them in the two lanes of one AVX2 register when available | x86 key setup (`Gcm::create`) 902 to 531 ns, expansion 3,170 to 1,526 cycles (2,159 with two SSSE3 chains); Pixel 5a key setup about 2.2 to 1.6 µs | Zen 3+, Pixel 5a |
| Several packets per batch (`Gcm::seal_many` and `open_many`, after intel-ipsec-mb's multi-buffer approach): each lane gets its own cached prefix and counter, which the kernel turns into planes with its own output transpose. Packets of up to two batches of blocks share batches | 64 packets per call on Zen 3+ with AVX2 prefix: 16 B 2.2×, 64 B 3.2×, 128 B 2.4×, 256 B 1.5×, 512 B 1.05× faster; on a Pixel 5a: 16 B 2.5×, 64 B 2.5×, 128 B 1.6×, 256 B 1.15×. `open_many` of 64-byte packets: 240 against 783 ns per packet on Zen 3+, 760 against 2,063 ns on the Pixel | Zen 3+, Pixel 5a |
| Small kernels for short runs: 4 and 6 blocks in the single-block layout on AVX2 (two blocks per register), 3 and 4 on NEON (one per register), whose independent chains overlap; per-engine costs and a plan computed at compile time choose the batches; opens up to 512 bytes take E(J0) from the payload batches in the default build; seal prepares wide keys and the prefix only when a batch needs them | Single packets, seal and open: 48 B 2.3–2.5× and 64 B 1.8–2.6× faster on Zen 3+, the i7-8700 and the Pixel 5a; 128 B 1.3–1.5× on x86; 256 B and up unchanged. Default-build rejection of 16–128-byte forgeries costs up to 2.6 times more | Zen 3+ (`perf`), i7-8700, Pixel 5a |
| One GHASH call per packet up to 160 bytes of AAD and data, copied into a padded buffer, and the last partial data block hashed with the lengths block otherwise; every call ends with a reduction | With 12 bytes of AAD: 16-byte seals 7%, 64-byte 4.5% and 128-byte 2.5% fewer cycles; neutral at 256 bytes, where a 480-byte limit made the copy cost more than it saved | Zen 3+ (`perf`) |
| `seal_many` and `open_many` in chunks of 64 requests, with the nonce prefixes of a chunk computed together (AVX2: four per call in two registers; NEON: three in three) and kept for both passes of `open_many` | Per 16-byte packet on Zen 3+: `seal_many` 549 to 415 cycles, `open_many` 733 to 422; per 64-byte packet 15% and 30% fewer. Pixel 5a: `open_many` 25% and 15% faster at 16 and 64 bytes | Zen 3+ (`perf`), Pixel 5a |
| AVX2 prefix kernels with two words per round group on Skylake-derived Intel cores (one shuffle port), selected by CPU model | i7-8700: kernel 4.5% faster, 1,400-byte seal and open 3–4% faster; llvm-mca's Skylake model agrees. Zen 3+ keeps four words (two cost 4.4% there) | i7-8700, Zen 3+ (`perf`) |
| NEON: Clang builds pin the two exp tables in registers | Cortex-A55 batch kernel 584 to 534 cycles per block (−8.6%); Cortex-A76 +0.8% | Pixel 5a |
| Seal batches reuse the fast open context, so wide keys are built once per packet instead of in every batch | NEON seal 9.55 to 9.19 µs; GCC x86 saves about 4 cycles per block in seal batches | Pixel 5a, Zen 3+ |
| The SSSE3 16-block batch on the shared kernel ([`prefix_planes.hpp`](../../src/arch/prefix_planes.hpp)) instead of its own word-by-word kernel, with Clang's forced unrolling off for that file (`MKV_NO_UNROLL`) | 3,138 to 2,939 cycles per call with GCC 16, 2,976 to 2,767 with Clang 23; with forced unrolling Clang took 3,500 (spills in 16 registers) | Zen 3+ (`perf`) |
| SSSE3 with wide-key and lane batches, like the other SIMD ciphers, but still a separate E(J0) block for opening: taking E(J0) from its batch, which costs five single blocks, made rejecting 1,400-byte forgeries 3.3 times slower | 1,400-byte seal and open 6-7% faster with GCC 16 and Clang 23; 16- and 64-byte `seal_many` and `open_many` about twice as fast. Clang's 256-byte packets take 1-2% more cycles at the same instruction count | Zen 3+ (`perf`, nanobench) |
| NEON S-box with exp tables over two periods (two-register TBL, 32 entries) and a separate log 11 table, so h = 13 log a + log b and l = 11 log a + log b need no mod-15 reduction: 12 instructions instead of 15, and a plain ADD instead of the saturating one | `neon-wide` 218 to 191 cycles per block on the A76 (−12.5%), 548 to 500 on the A55; 85 to 77, 203 to 177 and 195 to 167 on the X925, X4 and A720; a single block 17% fewer cycles | Pixel 5a, Find X8 (`simpleperf`) |
| The zero-case TBX index as h + 0x2b, the LFSR constant, with log 0 markers 0xd5 and 0xe5, instead of h - 0xc0 with a constant of its own | One register fewer; A76 191 to 187 cycles per block, X4 177 to 174; the A55 500 to 512 | Pixel 5a, Find X8 |
| Single-block XWords as e ^ swap(x ^ e) for e = x rotated by two words (the XOR of the other three words), one XOR fewer on the latency path | Part of the single-block gain above | Pixel 5a, Find X8 |
| `arm64-neon-sha3`: the NEON kernels compiled again with `-march=armv8.2-a+sha3`. Through an optional `Ops::xor3`, `prefix_planes.hpp` merges XWords with the next round key (each output is one EOR3 of the XOR of two words, a third word and its key word) and adds the last key there; the LFSR uses EOR3 for its sum and for s ^ xtime(f) | `wide` kernel 6–9% fewer cycles than `arm64-neon` on the same core (X4 173.7 to 157.3, A720 166.3 to 151.9, X925 74.3 to 70.0); single block 4–5% fewer; 1,400-byte packets 17–22% faster than before both NEON changes | Find X8 |
| One word per round group with EOR3 (two without) | X4 166.5 to 157.3 and A720 157.2 to 151.9 cycles per block (−3.5%); without EOR3 one word ties two on the A76 and costs 3% on the A55, so `arm64-neon` keeps two | Find X8, Pixel 5a |
| `arm64-neon-sha3` plan with 3-, 6- and 16-block batches at Cortex-A720 costs, chosen from every pair of 2-, 3-, 4- and 6-block kernels and the A720, X4, X925 and a mixed cost table by the worst average loss against each core's best plan over 1–40 blocks | Worst loss 3.7% (X4 3.4%, A720 2.9%, X925 3.7%), against 7.3% on the X925 for the `arm64-neon` choice of 3 and 4 blocks; 64-byte seal on the X925 1.03 to 0.57 µs with the other changes | Find X8 |
| GFNI selected automatically over AVX2 prefix when VBMI is not, after measuring an Intel Core i9-14900 (Raptor Lake; P-cores 0–15, E-cores 16–31, static GCC 16 and Clang 23 builds, wall-clock medians, best of three) | 1,400-byte seal on a P-core 1,532 to 1,425 ns with GCC (−7%) and 1,489 to 1,441 ns with Clang (−3%); on an E-core 4,720 to 3,812 and 4,780 to 3,858 ns (−19%). 256-byte seals and rejection of 1,400-byte forgeries likewise; 64-byte seals equal (shared small kernels). `x86-vpclmul` and `x86-pclmul` within noise on both cores | i9-14900 |
| GFNI fast open with final runs of up to four blocks in single blocks (`batch_tail_blocks` 3 to 4). Per call on the i9-14900 with GCC 16: single block 103 ns on a P-core and 143 ns on an E-core, 32-block wide batch 416 and 1,154 ns | Opens whose last run is four blocks: 560 bytes −3% (GCC) and −6% (Clang) on a P-core, −24% and −27% on an E-core; 1,072 bytes −2 to −4% and −17 to −18%. 1,400-byte opens and all rejections unchanged | i9-14900 |
| Portable cipher with bitsliced S-boxes: the block is transposed into four 32-bit planes (bit b of the low nibbles in one half, of the high nibbles in the other), x^14 = (x^4 x^3)^2 and the final product take three 31-operation GF(16) multiplications for all 32 nibbles, and squaring is two XORs. The linear layers run on four 32-bit words: one byte rotation and 4x4 byte transpose let the four LFSR steps run on all words at once, and XWords is one XOR sum. The short four-word loops are written out, because GCC vectorized them and moved values between SSE and general registers (0.95 against 0.68 µs per block) | Per block: Zen 3+ 14.9 to 0.68 µs with GCC 16 (22×) and 8.6 to 0.58 µs with Clang 23 (15×); Cortex-X925 13.0 to 1.14, A720 12.8 to 0.97, A76 12.0 to 0.93, A55 23.9 to 1.80 µs; 32-bit Arm on the A76 14.5 to 1.28 and the A55 28.1 to 3.12 µs. Fuzzing runs about five times as many inputs per worker | Zen 3+, Find X8, Pixel 5a |
| Portable two-block CTR batch (`portable_pair`): two blocks in the halves of 64-bit words, so each AND and XOR of the S-box planes and the word-wide linear layer serves both; each block still has its own plane transposes. The state also stays in planes from XWords (four shifts and XORs per plane) through the next round's first key, stored in planes by `portable_prepare`, so a round converts between bytes and planes once each way instead of twice | Per block on the U74 (1.5 GHz): GCC 13 4.62 µs single to 3.00 µs paired, Clang 18 4.11 to 2.86 µs; single blocks 4.03 and 3.59 µs. Zen 3+ with GCC 16: 0.68 to 0.43 µs paired, 0.56 µs single. Portable GCM seal of 1,400 bytes on the U74: 463 to 347 µs with GCC, 467 to 340 µs with Clang (6,069 and 4,915 µs before the bitsliced S-boxes). Key setup about 10% slower for converting the keys | SiFive U74, Zen 3+ |
| `Ghash::portable_mul`, an opt-in GHASH with integer multiplications (after BearSSL's `ghash_ctmul64`) for 64-bit targets without carryless multiplication | Per block on the U74: 886 to 281 ns with RV64GC builds (3.2×), 237 ns with Zba and Zbb. Portable 1,400-byte seals 348 to 299 µs with GCC 13 and 340 to 286 µs with Clang 18. Zen 3+: about 4× faster than the bit-serial GHASH | SiFive U74, Zen 3+ |
| Portable S-box inversion x^14 from the algebraic normal form of each bit (10 ANDs and 20 XORs on the planes) instead of the two multiplications of (x^4 x^3)^2 | U74 single block 4.02 to 3.33 µs with GCC 13 (−17%) and 3.56 to 3.27 µs with Clang 18 (−8%); pairs 3.00 to 2.92 and 2.83 to 2.73 µs per block. Zen 3+ pairs 0.43 to 0.40 µs with GCC 16, single blocks 0.54 to 0.48 µs with Clang 23 | SiFive U74, Zen 3+ |
| `portable-mul` with H^1..H^4 in the key and one bit reversal of the high products and one reduction per four blocks, the products of a group added first | U74 per block: GCC 14 239 to 207 ns, Clang 18 284 to 225 ns. GCC 13 spilled the group's products (1,102 loads against Clang's 200) and took 321 ns, so RISC-V builds with GCC before 14 keep one block per reduction (273 ns). GCC 13 on x86-64 has no such problem: groups of four 37.6 to 35.1 ns on an i7-8700. Zen 3+ 41 to 33 ns with GCC 16. With the inversion above, portable 1,400-byte seals on the U74 with `portable-mul` take 291 µs with GCC 13 (from 299), 266 µs with GCC 14 and 272 µs with Clang 18 (from 286), about 4,600 cycles per block; with the bit-serial GHASH 338 µs and 331 µs (from 348 and 340) | SiFive U74, Zen 3+ |
| Portable four-block CTR batch (`portable_quad`) that stays in byte planes for every round, after BearSSL's `aes_ct64`: plane k holds bit k of all 64 bytes, lane 16 j + 4 w + b for byte j of word w of block b. The S-boxes need no nibble swaps (low and high nibbles are separate planes); the per-word byte rotation is one masked rotation per word; each LFSR step is a shift of the 16-lane segments with doubling as plane renaming plus three XORs; XWords sums within segments. The blocks convert to planes once per batch, and the round keys, spread over the four blocks, once per packet through the engine's wide batch (1,216 bytes, the size of `WideKeys`). The plan keeps pairs for runs of two or three blocks, since spreading the keys costs about one single block | Per block, cycles and instructions: Zen 3+ GCC 16 1,735 / 5,543 for a pair to 825 / 3,050, Clang 23 1,737 / 5,250 to 695 / 2,866. U74 (RV64GC) per block, cycles and instructions for a pair against the quad batch: GCC 13 4,199 / 6,943 to 2,106 / 3,473, GCC 14 3,866 / 6,446 to 1,849 / 3,121, Clang 18 3,943 / 5,304 to 1,913 / 2,742; with Zba and Zbb the quad batch takes 1,824 cycles with Clang. Portable GCM seals of 1,400 bytes with `portable-mul` on the U74: 272 to 155 µs with Clang 18, 291 to 175 µs with GCC 13, 266 to 152 µs with GCC 14; with the bit-serial GHASH 331 to 213 µs (Clang). i7-8700: 36.4 to 19.9 µs (Clang 18) and 43.3 to 22.9 µs (GCC 13). Zen 3+: 38.7 to 20.3 µs (Clang 23), 39.5 to 22.3 µs (GCC 16). Packets of 16 and 64 bytes are no slower. Also faster on Arm: 32-bit Cortex-A76 961 to 583 ns per block against the pair, A55 2,702 to 1,669 ns | SiFive U74, Zen 3+, i7-8700, Pixel 5a |
| SIMD batches of independent blocks for ECB and XTS (`src/arch/block_planes.hpp`): the rows transposed to byte planes as in the lane batch, all nine rounds, and the transpose back, on every SIMD backend through its CTR Ops. Final runs shorter than a batch pad into one more batch from 3 to 6 blocks on, by each backend's batch and single-block costs, and use single blocks below that | `x86-avx2` on Zen 3+, cycles: ECB of 87 blocks 45,900 to 7,200 (CTR of 88: 6,900), 16 blocks 8,450 to 2,550; XTS of 1,400 bytes 49,700 to 11,700. `x86-ssse3`: ECB of 87 blocks 45,900 to 18,100. `arm64-neon` on the Pixel 5a's Cortex-A76 (Clang, `simpleperf`): 16 blocks 3,310 cycles (207 per block, 198 for 64 blocks) against 810 per single block. `wasm-simd128` under V8: 16 blocks 880 ns against 143 per single block. The padding thresholds come from those single-block and padded-batch costs: a padded AVX2 batch for 4 blocks took 2,540 cycles against 2,110 for single blocks, so AVX2 pads from 5 blocks, NEON from 5 (also with EOR3: on the Find X8 a padded batch took 2,900 to 3,300 cycles on the X925, X4 and A720 against about 700 per single block), SIMD128 from 7, SSSE3 from 6, GFNI from 5 (on the P-cores of a Core i9-14900 a padded batch took 487 ns against 103 per single block; its E-cores would pad only from 10, GFNI, or 13 blocks, AVX2) and AVX-512 VBMI from 3, an estimate from llvm-mca's Granite Rapids model | Zen 3+, Pixel 5a |
| A GHASH input buffer of 1 KiB instead of 4 KiB in `seal_many` and `open_many`, for the stack | Peak stack with `x86-avx2`, measured by painting a thread's stack: `seal_many` of 64 packets 14.0 to 11.0 KiB, `open_many` 18.5 to 15.5 KiB (before the buffer: 8.4 and 13.0 KiB). Cycles per packet unchanged within ±1.6% over two runs. Single calls need about 2 to 4 KiB (`Gcm::seal` 1,400 bytes 3.1 KiB, ECB and XTS of 4,096 bytes 3.8 to 4.1 KiB, `encrypt_units` of 32 sectors 5.0 KiB); the rest of `open_many`'s stack is its two lane packers, sized for 64 lanes, and the per-chunk arrays | Zen 3+ |
| Nonce prefixes for `seal_many` and `open_many` 32 at a time in byte planes (`prefixes_in_planes`): the counter blocks transposed as in the lane batch, the first round on words 0..2 only, word 3 of the second from their XOR, and the transpose back, instead of four at a time in the single-block layout. Runs of 9 nonces (AVX2) or 4 (NEON, SIMD128, batches of 16) or more pad into a batch: a batch costs about the same for any count (Zen 3+ 135 ns, i9-14900 P-core 92 ns against 75 for five to eight nonces four at a time; A76 560 cycles, X925 254, X4 430, A720 437; V8 about 190 ns), against about 60 ns per four nonces on Zen 3+ and 70 to 160 cycles per nonce with NEON | `x86-avx2` on Zen 3+, cycles per packet over three runs: `seal_many` 16 B 308-312 to 273-274, `open_many` 16 B 311-317 to 282-284, 64 B 565-572 to 518-523 and 557-563 to 529-531. Single packets have the same instruction counts; their cycles moved by up to ±3% with the code's addresses. `arm64-neon-sha3` on the Find X8, cycles per packet: `seal_many` 16 B X925 275 to 224, X4 491 to 415, A720 545 to 450; `open_many` 16 B 287 to 233, 517 to 440, 576 to 481; 64 B 8-10% less. `arm64-neon` there: `seal_many` 16 B X4 538 to 448, A720 589 to 479. `wasm-simd128` under V8: `seal_many` 16 B 334 to 317 ns, the rest within the noise of the runs | Zen 3+, Find X8, Zen 3+ (V8) |
| `Xts::encrypt_units` and `decrypt_units` for requests of consecutive data units, such as disk sectors: the units' tweaks are encrypted in one call of the tweak key's block batch, and the batch functions take a tweak per unit (`UnitTweaks`), so batches run across unit boundaries with the keys replicated once per request. With 8 tweaks, the tweak batch is a padded batch of 32 on AVX2, about 300 cycles per tweak instead of 530 for a single block, which limited the gain | `x86-avx2` on Zen 3+, against one call per sector: 8 sectors of 512 bytes 28,000 to 24,800 cycles to encrypt and 28,900 to 26,300 to decrypt; 32 of 4,096 bytes 718,000 to 694,000 and 763,000 to 744,000. `x86-ssse3` 3% and the portable cipher 10% faster for 8 sectors of 512 bytes | Zen 3+ |
| A Skylake variant of the AVX2 inverse batch, with the inverse rounds in groups of two words like the Skylake CTR kernels, and padding from six blocks in both directions on Skylake-derived cores (five elsewhere). Interleaving the LFSR steps of all four words, as `round_on_words` does, spilled registers and cost 10% on Zen 3+, so each word runs its four steps in turn | i7-8700: ECB decryption of 87 blocks 2,160-2,220 to 2,090 ns (encryption 2,050), XTS decryption of 4,096 bytes 6,850-7,310 to 6,570 ns; 5-block runs 710-790 to 630-670 ns as single blocks | i7-8700, Zen 3+ |
| AVX2 and SIMD128 inverse S-boxes with the tricks of their forward ones, instead of the shared table inverse S-box: AVX2 blends the zero-case outputs (L^14 << 4 \| H^14, from two lookups) in with one VPBLENDVB keyed on the saturated log sum, and SIMD128 uses log-0 markers so that one index into two 16-byte tables gives the zero cases, as its forward S-box does. SSSE3 has no VPBLENDVB (SSE4.1) and keeps the shared one | `x86-avx2` on Zen 3+: ECB decryption of 87 blocks 8,770 to 7,720 cycles (encryption 7,300), XTS decryption of 1,400 bytes 12,000 to 11,100; a padded inverse batch then pays off from 5 blocks instead of 6. `wasm-simd128` under V8: 16 blocks 1,130 to 1,030 ns (encryption 880), XTS decryption of 4,096 bytes 17,500-18,700 to 15,700-15,800 ns | Zen 3+ |
| XTS through the batches as one call per data unit, after the Linux and OpenSSL XTS code: the batch functions take the running tweak (null for ECB), and each batch writes its tweak rows and XORs them while loading and storing its rows (`xor_row`), instead of XTS XORing the blocks into a buffer around calls of up to 64 blocks; the keys are replicated once per unit. The tweaks for a batch are generated with the tweak in two 64-bit registers (`fill_tweaks`) instead of a byte-wise doubling per block. ECB gets its own instantiation without the tweak code | `x86-avx2` on Zen 3+: XTS of 1,400 bytes 11,800 to 10,500 cycles to encrypt and 13,400 to 12,000 to decrypt; 4,096 bytes 6,470 to 5,400 ns and 7,540 to 6,400 ns, of which the register tweaks gave 8-12%; 512 bytes 920 to 820 ns. ECB unchanged in instructions (about 20 more per call). `wasm-simd128` under V8: 4,096 bytes 16,450 to 13,740 ns and 19,960 to 17,960 ns. A local copy of the tweak in the single-block loop made units of 1 to 4 blocks 4% slower and was dropped; units of 4 blocks stay 4% slower than before, from the per-block tweak XORs around single blocks | Zen 3+ |
| SIMD inverse batches for ECB and XTS decryption (`inverse_block_batch`): the forward steps mirrored on byte planes with the same replicated keys, including the folded S-box constant and AVX2's LFSR offset; XWords is its own inverse and each LFSR step runs backwards with the forward `xtime`. Each backend adds an inverse S-box: the shared table one (`src/arch/inverse_sbox.hpp`) for SSSE3, AVX2 and SIMD128, GFNI inversions and squarings, VBMI's permutes on an inverse table, and a NEON one in 13 instructions with the forward S-box's TBX trick. Runs shorter than a batch use a SIMD inverse single block, the single-block layer run backwards, from the same thresholds as encryption (8 blocks for SIMD128). It replaced the portable inverse cipher there, which took 2,350 cycles per block on Zen 3+ against 579 for SSSE3, and 1,850 on the A76 against 780 for NEON; that cut 1-block ECB decryption 4 times and XTS decryption of 1,400 bytes from 17,000 to 13,400 cycles, the two stolen blocks | ECB decryption of 87 blocks on Zen 3+: `x86-avx2` 88,000 to 8,880 cycles (encryption 7,230), `x86-ssse3` 88,000 to 18,100; XTS of 1,400 bytes 96,200 to 17,100. NEON on a Cortex-A76: 16 blocks 3,370 cycles (encryption 3,310), 5,310 with the shared table inverse S-box | Zen 3+, Pixel 5a |
| Inverse batches with EOR3 add the keys inside XWords, as the forward ones do: `equivalent_inverse_keys` replaces the final key and the first key of every round but the first by their XWords once per call (XWords is linear, as AES's equivalent inverse cipher moves keys across InvMixColumns), and `xwords_keyed` then adds each one, so the inverse rounds before it end without a key addition. Backends without `Ops::xor3` are unchanged | `arm64-neon-sha3` ECB decryption, cycles per call: 16 blocks X4 3,315 to 3,254 (−1.8%), A720 3,179 to 3,151 (−0.9%), X925 1,370 to 1,371; 64 blocks X4 12,944 to 12,552 (−3.0%), A720 12,336 to 12,057 (−2.3%), X925 5,114 to 5,008 (−2.1%). Encryption 2,966, 2,868 and 1,335 for 16 blocks | Find X8 (`simpleperf`) |
| Inverse LFSR steps with EOR3 in the inverse batches, as the forward ones and the NEON inverse single block do: each dropped element is `xtime_xor(s0 ^ s2, xor3(s3, s1, s2))` instead of plain XORs, which Clang 21 had only partly turned into EOR3. In the 16-block inverse batch, 64 fewer EOR3, 32 fewer EOR and 1,456 to 1,223 stack loads and stores of q registers. Backends without `Ops::xor3` are unchanged | `arm64-neon-sha3` ECB decryption, cycles per call: 16 blocks X4 3,256 to 3,116 (−4.3%), A720 3,149 to 2,989 (−5.1%), X925 1,371 to 1,329 (−3.1%); 64 blocks X4 12,552 to 12,005 (−4.4%), A720 12,055 to 11,425 (−5.2%), X925 5,008 to 4,821 (−3.7%), now below `arm64-neon` (3,142, 3,105 and 1,348 for 16 blocks). XTS decryption of 32 units of 4,096 bytes −4.3% on the X4 and A720, −2.0% on the X925. Encryption unchanged | Find X8 (`simpleperf`) |
| Portable inverse batch of four (`portable_inverse_quad`) for ECB decryption, the four-block batch run backwards in the same byte planes: XWords is its own inverse, the inverse S-box takes the same two inversions and two multiplications, the inverse LFSR step shifts the segments the other way, and the per-word byte rotation is undone by the opposite rotations. It uses the same spread keys | ECB decryption of 87 blocks with GCC 16: 154,300 to 88,000 cycles (1,770 to 1,010 per block), against 78,500 for encryption; 4 blocks 7,060 to 6,130 cycles | Zen 3+ |
| Portable fast open from 48 to 512 bytes (`fast_open_min_bytes` and `fast_open_max_bytes`): E(J0) and the first three payload blocks from the first four-block batch, the tag checked before the rest of the keystream, with single blocks only for a last run of one block (`batch_tail_blocks` 1). Before, `short_open` computed the whole keystream with E(J0) in a spare lane and then checked the tag | U74, open and reject of forged tags (minimum of three interleaved runs): 64 bytes 15.36 to 15.26 µs and 15.15 to 11.65 µs (Clang 18, `portable-mul`), 128 bytes 22.22 to 21.91 and 21.81 to 12.56 µs, 256 bytes 36.48 to 35.63 and 35.52 to 14.98 µs; GCC 13 and 14 alike (256-byte rejects 39.87 to 17.20 µs). Seals, and opens of 16, 32, 1,400 and 16,384 bytes take the same path as before. i7-8700: 256-byte rejects 4.39 to 1.77 µs (Clang 18), 5.12 to 1.98 µs (GCC 13) | SiFive U74, i7-8700, Zen 3+ |
| `wasm-simd128`: the NEON kernels on `i8x16.swizzle`, which returns zero past its table like TBL. The exp tables span one period with `min_u(x, x - 15)` as the reduction mod 15 (one swizzle each instead of two for 32 bytes), and the zero-case outputs come from two 16-byte tables indexed by h + 0x2b | 1,200-byte seal from 24.7 to 14.7 µs with `portable` GHASH and from 17.4 to 7.2 µs with `portable-mul` (V8); 23.9 to 7.8 µs with `portable-mul` in Firefox | Zen 3+ |
| SIMD128 tables and constants loaded through a pointer hidden from the compiler. As `v128.const`, V8 rebuilt each from immediates (MOVQ and PINSRQ) at every use on x86-64 | 16-block batch from 2,100 to 790 ns, single block from 294 to 220 ns | Zen 3+ (V8) |
| SIMD128 LFSR doubling as an add of a hidden copy, and the high nibble from a 16-bit shift. LLVM turned the add and the sign mask into byte shifts, which V8 expands on x86-64 | Part of the gain above | Zen 3+ (V8) |
| SIMD128 single-block byte masks loaded like the tables | Single block from 220 to 163 ns; the fast open tail threshold rose from 3 to 4 blocks | Zen 3+ (V8) |
| Relaxed SIMD as a build option (`MKV_WASM_RELAXED_SIMD`): the three log and two exp lookups, whose indices are below 16 or at least 0x80, use `i8x16.relaxed_swizzle`, which V8 compiles to PSHUFB without the saturating add that keeps indices past 15 at zero | 16-block batch 15–20% faster under V8; 1,200-byte seal 7.2 to 6.5 µs in Node.js and 7.8 to 7.2 µs in Firefox | Zen 3+ |
| `portable-mul` in WebAssembly builds: SIMD128 for the byte swaps and bit reversals, which WebAssembly has no scalar instruction for, and no auto-vectorization, whose `i64x2.mul` V8 expands into several instructions on x86-64 | Per block 47 ns auto-vectorized and 38 ns scalar, to 34 ns; a single block from 55 to 47 ns. GCC and Clang code for x86-64 and RISC-V stayed within 1% in size | Zen 3+ (V8) |
| `portable-mul` as the automatic GHASH in every WebAssembly build, since engines compile `i64.mul` to the host's multiplication | 1,200-byte seals with `wasm-simd128` 14.7 to 7.2 µs (V8 on Zen 3+), 34.4 to 24.2 µs (Chrome on a Pixel 5a); with the portable cipher 24.7 to 17.4 µs and 52.0 to 39.9 µs | Zen 3+ (V8), Pixel 5a (Chrome) |
| `portable-mul` as the automatic GHASH without carryless multiplication on x86-64 and AArch64 too (no PCLMULQDQ or PMULL, MSVC for ARM64, portable-only builds) | 1,400-byte `arm64-neon` seals with the GHASH forced off PMULL: Cortex-A76 31.1 to 19.0 µs, Cortex-A55 70.0 to 50.7 µs; GHASH alone (rejects) 24.9 to 12.7 and 48.0 to 28.7 µs. About 4× faster GHASH on Zen 3+ (above) | Pixel 5a, Zen 3+ |
| `seal_many` and `open_many` write the GHASH inputs of a chunk's short packets (AAD and data of up to 160 bytes) into one buffer, then hash them all: a load that spans several recent stores waits for them to complete, which each packet's copy, lengths block and returned hash did before, and independent hashes now overlap | Per packet, two runs: `seal_many` 16 B 341 to 310 and 343 to 314 cycles, 64 B 594 to 583 and 595 to 580; `open_many` 16 B 352 to 338 and 353 to 337, 64 B 603 to 609 and 602 to 610. Single packets unchanged within ±2% | Zen 3+ (nanobench) |
| `tags_equal` compares 64-bit words instead of bytes, still with one OR of the differences and a value barrier | Per packet, two runs: `open_many` 16 B 338 to 318 and 337 to 321 cycles, 64 B 609 to 584 and 610 to 589; rejects of 256 and 1,400 bytes 3–4% fewer, other single packets within 2% | Zen 3+ (nanobench) |
| `LanePacker::add` takes a run of counters and keeps the lane count in a local variable: with one call per block, the byte stores into the lane arrays made the compiler reload and store the count for every block | Per packet, two runs: `seal_many` 16 B 311 to 307 and 311 to 308 cycles, 64 B 578 to 567 twice; `open_many` 16 B 317 to 312 and 318 to 313, 64 B 584 to 558 and 583 to 560. Single packets, whose code did not change, moved by up to 3% with the code alignment | Zen 3+ (nanobench) |
| One-byte lane counters: `fits_lanes` keeps every counter of a shared packet at most 2 × 64, so `LanePacker` stores bytes in an aligned array and `lanes_ctr` loads them as the low plane of word 3, the other three planes zero. The kernel built four planes from 32-bit counters with 128 byte stores and four loads that waited for them | `avx2_lanes_ctr32` 2,350 to 2,180 cycles per batch of 32 (`perf stat`; the single-nonce `avx2_wide_ctr32` takes 2,150). Cycles per packet, medians of five interleaved runs: `seal_many` 16 B 280 to 270, 64 B 538 to 515; `open_many` 16 B 282 to 279, 64 B 545 to 521. `x86-ssse3`, four runs: `seal_many` 16 B 648 to 640, 64 B 1,206 to 1,178; `open_many` 16 B 668 to 652, 64 B 1,243 to 1,188. Single packets, `ctr`, ECB and XTS have the same code and instruction counts; their cycles moved by −2% to +2% with its addresses. `wasm-simd128` under V8: within the noise of the runs | Zen 3+ (nanobench, `perf stat`) |
| `Ghash::wasm_simd128`, a GHASH for SIMD128 builds (automatic until the phone measurements of open direction 1; now selected by the caller): `portable-mul`'s integer products of every fourth bit, on 16-bit pieces with `i32x4.dot_i16x8_s`, which V8 compiles to one PMADDWD on x86-64 (`i64x2.mul` takes eight instructions there, and `i64x2.extmul_low_i32x4_u` two unpacks and a PMULUDQ). A group of eight blocks has one 16-bit lane per block and its power of H, so each dot product also adds the products of two blocks. Three Karatsuba levels give 27 leaf products of 16-bit pieces, each 16 dot products of the four sets of bits, shifted down to bits 0, 4, 8 and 12 so that they stay positive and a sum of two products never carries out of a column. The leaves of H^8..H^1 are split into sets once per call, those of the data in the leaf loop. Runs of up to four blocks use `portable-mul`, final runs of five to seven a group padded with zero blocks, and the key holds H^1..H^8, with H^6 and H^8 as squares | GHASH per block against `portable-mul`, alternating runs: 1 to 4 blocks the same, 5 blocks 1.19×, 8 blocks 1.95×, 64 blocks (1 KiB) 2.3×, 4,096 blocks (64 KiB) 2.4× (17 against 41 ns in these runs). llvm-mca (`znver3`) on V8's code: about 460 cycles per group, 14 per leaf of 48 vector instructions with 16 PMADDWD. `mkv_microbench` medians of eight alternating runs: seal 1,400 B 9.24 to 7.19 µs, open 8.86 to 6.94 µs, reject 4.65 to 2.80 µs; 256 B 2.36 to 2.01, 1.98 to 1.66 and 1.80 to 1.45 µs; 64 B 7-9% less; GMAC 1,400 B 3.80 to 1.85 µs; 16-byte packets within the noise of the runs; key setup 1.30 to 1.47 µs for the four further powers. Wiping the 1,728 bytes of H's leaves from the stack after each call, as the cipher kernels wipe their wide keys, added 0–4% to most of these in six alternating runs (GMAC 256 B 526 to 561 ns), within runs that spread 15–30% | Zen 3+ (V8) |

## Tried and dropped

| Idea | Result | Measured on | Why |
|---|---|---|---|
| GFNI batch costs and words per group from Raptor Lake measurements instead of llvm-mca's Granite Rapids model | Per call, P-core and E-core with GCC 16: 4-block kernel 142 and 421 ns, 6-block 196 and 629 ns, 32-block 416 and 1,154 ns, single block 103 and 143 ns. The current plan is the best plan for the P-cores and loses 2.7% (GCC) or 1.8% (Clang) on average on the E-cores over runs of 1–40 blocks; plans fitted to the E-cores or a blend lose as much on the P-cores. Two words per group tie four on the P-cores and lose 2% on the E-cores; one word loses up to 20% | i9-14900 | The core types want opposite choices for runs of two and three blocks, which the E-cores run faster as single blocks, so one plan cannot suit both; the P-core plan is kept |
| Portable fast open for every packet of 32 bytes or more | U74: 32-byte opens 0.3 µs slower with Clang 18 and 1.2-1.3 µs (11%) with GCC 13 and 14; 1,400-byte opens within ±0.45 µs, but rejects 24.74 to 30.83 µs with `portable-mul` (Clang 18) and 83.38 to 89.38 µs with the bit-serial GHASH; 16,384-byte rejects 6-8 µs slower | SiFive U74, i7-8700, Zen 3+ | Two payload blocks need the four-block batch and its key spreading, where a pair and a block cost less. Above 512 bytes the batch and key spreading cost more than the separate E(J0) block they replace for rejection, and save under 0.3% of a valid packet |
| `portable-mul` groups of two or three blocks, and loading each power of H where it is used instead of once per call | Two blocks 285 ns with GCC 13 and 257 ns with Clang 18, three 324 and 235 ns, against 273 (one block) and 225 ns (four); per-use loads 392 and 252 ns | SiFive U74 | More live powers only hurt GCC 13, and the loads were not hoisted |
| Portable S-box with the 16 high and 16 low nibbles of a block packed into one 64-bit word each, and lane-wise GF(16) arithmetic by shifts and masks | 0.89 µs per block with GCC 16, 0.83 µs with Clang 23 (17× and 10×) | Zen 3+ (`perf`) | 14,900 instructions per block at 4.2 per cycle: the shifts and 64-bit masks cost more than bitsliced planes. Computing a x^2 and a x^3 straight from a, to shorten the multiplication's chain, did not help |
| `wasm-simd128` with one or two words per round group instead of four | 840 ns per 16-block batch for both, against 790 ns | Zen 3+ (V8) | x86-64 hosts have 16 vector registers either way |
| Relaxed swizzle for the zero-case lookups too | Not possible with markers alone | | Their indices must stay below 16 or at least 0x80 in every case; the constraints on the log 0 markers and the two offsets have no solution, so they would need an extra instruction each, which is what the plain swizzle costs |
| GHASH stitched into the first CTR batch | No gain | i7-8700 | The batch is throughput-bound, and PSHUFB and PCLMULQDQ compete for port 5 on Skylake |
| Software-pipelining the rounds | 5% slower | i7-8700 | |
| A smaller loop body for the micro-op cache | 7–10% slower | i7-8700 | |
| Phase-by-phase order within the word pairs | No gain | i7-8700 | Four words phase by phase later gained 10% on Zen 3+ |
| Inlined GFNI kernel with two words per phase | More cycles despite fewer instructions | llvm-mca, Granite Rapids | Latency-bound on the LFSR chain; four words fixed it |
| Clang 18 instead of GCC 13; `-mtune=skylake` | No change | i7-8700 | |
| A VEX-encoded GHASH copy | 188 to 183 ns | i7-8700 | Too small to justify a second GHASH |
| VBMI S-box with two masked VPERMI2B into the input, avoiding table copies | 7% slower on the Granite Rapids model, 12% faster on the Ice Lake model; the Zen 4 model also favors the current form | llvm-mca only | Golden Cove permutes are three micro-ops and register copies are free; untested on real hardware |
| `#pragma GCC unroll 16` for both compilers | GCC x86 `avx2-wide` from 66.9 to 74.4 cycles per block | Zen 3+ | GCC unrolls these loops by itself; `MKV_UNROLL` now applies to Clang only |
| Packing every packet size into shared batches | 1,400-byte packets 7% slower than with their own batches | Zen 3+ | The per-lane path writes keystream and XORs it separately; the limit is two batches |
| AVX2 small kernel with four registers (8 blocks) | 1,776 cycles, 222 per block, against 174 per block with three registers | Zen 3+ | Spills; the plans use 4 and 6 blocks |
| NEON small kernels with 4 or 6 registers under GCC | 3,289 and 5,136 cycles, against 1,467 and 2,359 with Clang 18 | Pixel 5a | GCC spills them; the GCC build's costs keep its plans off the 4-block kernel |
| Choosing batches at run time by cost with a one-step lookahead | About 1,200 more instructions per 256-byte seal and 2,700 per 1,400-byte seal, 5–12% slower | Zen 3+ (`perf`) | Replaced by the compile-time plan |
| AVX2 LFSR step with compare and AND instead of the PSHUFB trick, to relieve Skylake's shuffle port | No change on the i7-8700 | i7-8700 | Kept the PSHUFB form |
| NEON on the Cortex-A55: one or four words per group, the BSL S-box, pinning all tables, or only the zero or log tables | 1–10% slower than the chosen form on the A55 or the A76 | Pixel 5a | GCC needs no pinning: its default runs at 498 cycles per block on the A55, and pinning the exp tables cost it 4–6% |
| `make_wide_keys` in plain C++ | Clang's per-call key path about 3 cycles per block slower on x86, 10 on NEON | Zen 3+, Pixel 5a | Each Ops now supplies a vector `spread_key` |
| AES instructions (AESE) for the S-box, with affine maps around them | Not possible | Analysis | The MKV S-box has differential uniformity 6 and nonlinearity 108; any affine equivalent of GF(2^8) inversion has 4 and 112 |
| NEON S-box with the inverse-based select of the AVX2 S-box (two TBL, SLI, compare, BSL) | 239.8 cycles per block | Pixel 5a | Replaced by the TBX form above |
| The zero-case TBX split into two one-register TBX, each with its own marker, so no consecutive register pair is needed | 214 to 229 cycles per block with Clang 18, 203 to 216 with GCC | Pixel 5a | One more SUB and constant per S-box; the two-register TBX is cheap on the A76 |
| Other `SboxRegisters` pinning: none at all, only the tables, the constants with the zero table or the log tables, or only the mask and reduction constants | 1–4% slower than pinning the three constants with at least one compiler; mask and reduction only gave GCC 198.1 but Clang 18 213.4 | Pixel 5a | Constants rebuilt with MOVI take a vector pipe; pinned tables spill. Measured with the earlier S-box |
| NEON S-box without TBX: the zero-case outputs stored in the exp tables at indices past 31, with three- or four-register TBL (10 or 11 instructions) | Not built | Analysis, Find X8 instruction probe | TBL with three registers takes two slots and with four three, so both forms use as many slots as the TBX form or more |
| EOR3 left to the compiler (`-march=armv8.2-a+sha3` on the plain source) | No EOR3 emitted by Clang 18 | Find X8 | The kernels call `veor3q_u8` explicitly |
| `arm64-neon-sha3` with four words per group, or the h - 0xc0 TBX index | 0.5–2% more cycles than one word with the h + 0x2b index on the X4 and A720 | Find X8 | |
| `arm64-neon-sha3` inverse batches with one or two words per round group (`inverse_group`) instead of four, alone and with the EOR3 inverse LFSR step | ECB decryption of 64 blocks against four words, without the EOR3 step: one word X925 +5.4%, X4 +0.8%, A720 +0.5%; two words +3.5%, −1.3%, +0.1%. With it: one word −1.5%, −4.7%, −3.3% and two words +3.1%, −4.3%, −2.8% against −3.6%, −4.3%, −5.2% for four; 16 blocks alike. XTS decryption of 4,096-byte units: one word +0.2%, −3.4%, −3.0% against −2.0%, −4.3%, −4.3% | Find X8 (`simpleperf`) | Unlike the forward rounds, which run fastest one word at a time with EOR3, the inverse ones gain only 0.3% on the X4 from it and lose on the X925 and A720 |
| A plan per core type for the Find X8's three core types | Not built | Find X8 | Threads move between cores; the shared plan stays within 4% of each core's best |
| PMULL GHASH with EOR3, after Arm's `unroll8_eor3` GCM in OpenSSL: products accumulated two blocks at a time with EOR3, EOR3 in the reduction, and the powers with their folded halves loaded once per call | X4 5.58 to 4.94 and A720 5.92 to 5.43 cycles per block, but X925 4.42 to 4.58; 13.5 to 11.9 instructions per block. About 0.3–0.4% of a 1,400-byte packet on the X4 and A720, and 0.1% slower on the X925 | Find X8 (`simpleperf`) | Too small for a third arm64 source file and its dispatch. Without EOR3, the paired form takes 13.8 instructions per block and 3–4% more cycles on the A720 and A76: Clang already keeps the powers and folds in registers |
| Code-structure costs found while moving the CTR driver out of the GCM code, each fixed: spans as arguments pushed `ctr` to eight arguments and two on the stack on x86-64; an inlined 8-byte `xor_bytes` was left rolled by Clang; replacing `ctr`'s byte loops with `xor_bytes` lost the compilers' vectorized byte loops; and Clang outlined `ctr`'s per-batch lambda | Up to 30, 200, 520 and 20-per-batch instructions per packet respectively | Callgrind (x86), `simpleperf` (Pixel 5a) | Check instruction counts per packet after any restructuring of `src/gcm/` or `src/engine/`, on both compilers and both architectures |
| `ctr` with a caller-chosen first counter for raw CTR: the nonce and counter in a struct built on the stack, or the counter as a seventh argument | Struct: 6 more instructions per seal and 18 more cycles for 16-byte seals (2%), 40–120 more for 256-byte opens (2–4%), likely from forwarding three narrow stores into wider loads. Seventh argument: 7–10 more instructions and about 12 more cycles for 16-byte opens and rejects (1–1.6%) | Zen 3+ (nanobench, GCC 16) | GCM now passes the counter as `std::integral_constant`, which takes no register, and matches the old instruction counts. 256-byte opens and rejects still measure 1–2.5% slower and seals 1.5% faster with the same instructions, a gap that shrinks with `-falign-functions=64 -falign-loops=32`. The Pixel 5a showed no change, and neither did `wasm-simd128` under V8 (medians of 20 alternating runs within 1.3%) |
| A full 256-byte S-box table in 16 registers, as in the Linux and OpenSSL SM4 NEON code: TBL and three SUB with TBX over four registers each | Not built | Analysis, Find X8 instruction probe | 7 instructions, but four-register TBL and TBX take about three slots each, so about 15 slots against 13; the 16 state planes leave no room for 16 table registers |
| A bitsliced S-box, as in the Linux `aes-neonbs` AES | Not built | Analysis | The MKV S-box is a product of GF(16) powers (a^8 b^11 and a^11 b away from zero): about six field multiplications plus the zero-case selection, over 200 gates per 128 bytes against 96 TBL-form instructions |
| Hamburg's vector-permute AES (`vpaes`) S-box structure | Already matched | Analysis | It needs 9 TBL and about 8 other instructions per S-box; its encoding of 1/0 as 0x80, so that TBL returns zero, is the log-0 marker trick used here |
| Interleaving scalar blocks with the NEON ones, as OpenSSL does for ChaCha20 | Not possible | Analysis | A scalar MKV S-box needs secret-indexed table lookups, which are not constant-time |
| Inverse rounds in groups of two words for AVX2 (Zen 3+, Raptor Lake) and GFNI, as for Skylake-derived cores (`inverse_group`) | ECB decryption of 87 blocks, groups of four against two: i9-14900 P-core GFNI 1,455 against 1,510 ns, AVX2 1,595 against 1,596 ns (XTS of 4,096 bytes 4,810 against 4,710 ns); Zen 3+ AVX2 7,850 against 8,350 cycles | i9-14900, Zen 3+ | Only the single shuffle port of Skylake-derived cores gains from two words; GFNI and Zen lose |
| Padding portable ECB and XTS runs of 3 blocks into the batch of four, on the in-order SiFive U74 | Per call with GCC and `-march=rv64gc` (no Zbb, like RV64IMAC), encryption/decryption: 3 blocks as a pair and a single block 9,370/9,000 ns, 4 blocks as a batch of four 10,410/10,570 ns (its key spreading costs about 4,000), 2 blocks as a pair 6,040/5,400 against 6,800/7,350 as single blocks. Decryption of 87 blocks costs 2% more than encryption (143,200 against 140,700 ns), against 12% on Zen 3+. XTS: `encrypt_units` of 8 sectors of 512 bytes 420 against 468 µs per-sector calls, 32 of 4,096 bytes 12.7 against 13.2 ms | SiFive U74 | The current choices (pairs for 2 and 3 blocks, the batch of four from 4) are already the cheapest there |
| `authenticate` taking the mask, with the lengths block written in place and whole blocks cleared, for every caller | `seal_many` 16 B 341 to 327 cycles per packet, but `open_many` 16 B 350 to 356 and 64 B 601 to 633; single packets within 3% | Zen 3+ (nanobench) | GCC wrote the lengths block in place with byte stores, which GHASH's loads waited for; writing a chunk's GHASH inputs before hashing them (above) avoids the stalls instead |
| Inline copy of the AAD and data in `hash_input`: 16-byte copies and two overlapping loads for the tail instead of `memcpy` | Cycles per packet: `seal_many` 16 B 314.7 to 313.0, 64 B 580.8 to 578.2; `open_many` 16 B 319.0 to 326.5, 64 B 588.3 to 589.5 | Zen 3+ (`perf stat`, fastest of five runs) | The library calls were not the cost |
| `hash_input` inline in `state.hpp`, so the tag loop of `many.cpp` inlines it | `seal_many` 16 B 311.5 to 318.8, 64 B 562.1 to 563.4; `open_many` 16 B 312.9 to 326.7, 64 B 564.3 to 573.4 | Zen 3+ (`perf stat`, fastest of five runs) | A larger loop with the same two `memcpy` calls |
| Fixed-size XOR for whole payload blocks in the `seal_many` and `open_many` handlers | `seal_many` 16 B 310.9 to 312.5, 64 B 559.1 to 571.9; `open_many` 16 B 313.1 to 318.0, 64 B 563.9 to 575.1 | Zen 3+ (`perf stat`, fastest of five runs) | Slower with 16-byte vector loads of the keystream than with the 8-byte words of `xor_bytes` |
| One `x86-vpclmul` call hashing all GHASH inputs of a chunk, with `absorb` inlined and no indirect call per packet | `seal_many` 16 B 308.2 to 310.1, 64 B 560.3 to 567.2; `open_many` 16 B 312.8 to 310.5, 64 B 565.0 to 560.2 | Zen 3+ (`perf stat`, fastest of five runs) | Once the inputs are written first, out-of-order execution already overlaps the hashes of different packets |
| `LanePacker` handlers per run of consecutive counters of a packet instead of per block, with one XOR per run | `seal_many` 16 B 310.0 to 315.6, 64 B 561.3 to 558.2; `open_many` 16 B 310.6 to 329.1, 64 B 564.8 to 571.8. Instructions per 16-byte packet 1,062 to 1,091 and 1,076 to 1,133 | Zen 3+ (`perf stat`, fastest of five runs) | Runs are one or two blocks for short packets, and the run bookkeeping costs more than it saves |
| Nonce prefix batches in byte planes with GFNI's S-box for the GFNI and AVX-512 VBMI engines, instead of AVX2's | i9-14900 P-core, `x86-gfni`: 32 prefixes 94 against 92 ns; `seal_many` 16 B 45.4 against 44.2 ns, 64 B unchanged | i9-14900 | The prefix batch is a small share of a packet, and AVX2's S-box is as fast there; VBMI hardware was not available |
| Lane prefixes in planes without the input transpose, for example from the prefix batch's planes: lane j of a lane batch needs a byte of each prefix plane chosen per lane | Upper bound, with the transpose removed (wrong output): `avx2_lanes_ctr32` 2,185 to 2,150 cycles per batch of 32, about 2 cycles per 16-byte packet | Zen 3+ (`perf stat`) | The gather from prefix planes needs a byte permute across 64 nonces of a chunk, which AVX2 lacks: about 12 operations per plane against the transpose's 4 unpacks and a load |
| The lane batch's output as 32-byte stores of row pairs (`VPERM2I128` of two rows' vectors) instead of `VEXTRACTI128` and two 16-byte stores per vector | `avx2_lanes_ctr32` 2,195 to 2,183 cycles per batch, five runs | Zen 3+ (`perf stat`) | 16 fewer stores per batch save under one cycle per packet; not worth an Ops hook. Without the output transpose at all (wrong output), the batch took 2,125 |
| Skipping the S-boxes of the three zero counter planes in the first round of the lane batch, whose outputs depend only on the key and could be stored with the wide keys | Upper bound, with the S-boxes left out (wrong output): 2,188 to 2,159 cycles per batch | Zen 3+ (`perf stat`) | About 2 cycles per 16-byte packet for three more wide-key words per key and a different first round for lanes |
| `wasm-simd128` GHASH variants: the four sets of bits of the 27 data leaves stored per group (108 vector stores) instead of split in the leaf loop; the 27-leaf loop fully unrolled; a padded group from four blocks instead of five; H^5..H^8 by four multiplications instead of two and two squares | Stored sets: 2.0 to 2.2 times faster than `portable-mul` on long runs instead of 2.4, with 27 cycles per set of stores by llvm-mca. Unrolled, in a prototype: the same time per block. Four blocks: 0.93-0.94 times the speed of `portable-mul` as a padded group, 0.95-0.97 through `portable-mul` with H reversed per call. Key setup with four multiplications 17% slower than with `portable-mul` alone (1,497 to 1,751 ns), against 14% | Zen 3+ (V8) | Zen 3 stores one vector per cycle, and a padded group costs about as much as five `portable-mul` blocks |

## Open directions

In order of expected value:

1. **`wasm-simd128` GHASH on AArch64 and in other engines.** V8 compiles
   `i32x4.dot_i16x8_s` to SMULL, SMULL2 and ADDP on AArch64, three
   instructions for one PMADDWD. Against `portable-mul` in the same build
   (`mkv_microbench --hash`, alternating runs):
   - Headless Firefox 160 on Zen 3+ (three runs each): seal 1,400 B −24%,
     reject 1,400 B −42%, GMAC 1,400 B −57%, seal 256 B −13%, GMAC 64 B
     −12%, key setup +6%.
   - Chrome on the Pixel 5a (four runs): seal 1,400 B −14%, reject −25%,
     GMAC −29%, seal 256 B −10%, but GMAC 64 B +12%: the padded group of a
     5-block hash costs about six `portable-mul` blocks there, against about
     four under V8 on x86-64.
   - Chrome on the Oppo Find X8 (three runs), slower at every size: seal
     1,400 B +1.4%, 256 B +2.7%, 64 B (6 blocks) +9%, GMAC 1,400 B +4%,
     64 B +24%; `portable-mul`'s scalar multiplications are relatively
     faster on its cores.
   - Firefox 160 for Android (four runs each, with the program in a Web
     Worker, since Firefox stops a page script that blocks for about
     35 s): on the Pixel 5a much as Chrome, seal 1,400 B −15%, reject −26%,
     GMAC −31%, GMAC 64 B +13%; on the Oppo seal 1,400 B +51%, reject +69%,
     GMAC 1,400 B +94%, 64 B +113%. Its CTR and ECB, whose code did not
     change, took 2.9 times as long as in Chrome on the Oppo and longer than
     on the Pixel, so the worker probably ran on the Cortex-A720 cores (not
     checked), where the dot products cost far more than `portable-mul`.

   Since phones are most of the web's traffic, `portable-mul` is the
   automatic GHASH of WebAssembly builds again, and `wasm-simd128` runs only
   when the caller selects it. The threshold stays at 5 blocks, since wasm
   cannot tell the CPU apart. Ideas that could recover the Armv9 phones:
   - a lowering cheaper on AArch64 (`i32x4.extmul_low_i16x8_s` and
     `extmul_high` with the pair sums deferred, costlier on x86-64), or one
     engine-independent choice by timing both at first use;
   - fewer non-multiplications in the leaf loop, where 32 of the 48 vector
     instructions per leaf are not multiplications. Operands shifted within
     the positive 16-bit range (the sets of bits 0 to 2 in place, and
     shifted copies of two sets of each operand) would leave only three of
     the 16 products to shift after the masks, about four instructions
     fewer per leaf (8%), for two more stored vectors of H per leaf.
2. **WebAssembly in Safari.** The SIMD128 plan costs come from V8 on
   x86-64. On the Pixel 5a the kernels cost about the same relative to a
   single block, so the plan differs only for runs of exactly 7 blocks
   (two 3-block kernels and a block, about 10% slower there than the
   16-block batch). Safari (JavaScriptCore) needs a Mac or an iPhone.
3. **The NEON plans across core types.** The `arm64-neon` plan uses
   Cortex-A76 costs. On a Cortex-A55 the 3- and 4-block kernels gain
   nothing per block, so a 2-block run costs about 30% more there than two
   single blocks. The `arm64-neon-sha3` plan is a measured compromise for
   the X925, X4 and A720 (see above); a wide core such as the X925 would
   prefer the 16-block batch from 5 blocks on. Threads move between core
   types, so any choice per core type needs a compromise.
4. **Per-packet overhead of `seal_many` and `open_many`.** A 16-byte packet
   takes about 270 cycles in `seal_many` and 279 in `open_many` on Zen 3+:
   the lane kernel about 137 for its two lanes, the nonce prefixes in byte
   planes about 14, GHASH with its input copy about 35–40, and the rest,
   about 60, is spread over the checks, the lane packing, the handlers and
   the tag loop, where the attempts above found nothing larger than a few
   cycles. Of the AVX2 lane batch's 2,180 cycles per 32 lanes, the input
   transpose takes about 35, the output transpose about 55, and the rest
   is the rounds, as in the single-nonce CTR batch (2,150 cycles with
   its output transpose). Every lane runs the same rounds, and the
   benchmark's batches are full (two lanes per 16-byte packet, five per
   64-byte one), so no lane has less work to skip. The lane-specific
   attempts above save at most 2 cycles per packet each; further gains
   need cheaper rounds, which every CTR batch would share.
5. **AVX-512 VBMI on 256-bit registers** for Ice Lake and Tiger Lake, which
   now use AVX2 to avoid their 512-bit clock penalty, and probably Zen 4: a
   32-lane kernel with 256-bit VPERMI2B (4 permutes per S-box instead of
   AVX2's 19 micro-ops) and VPTERNLOGD for the three-way XORs. Needs that
   hardware to measure; SDE and llvm-mca can check and estimate it.
6. **Check the automatic VBMI choice on Zen 4.** VBMI is now selected
   automatically except on the Intel CPUs that Linux excludes for
   downclocking. Zen 4 runs 512-bit instructions as two 256-bit halves, so
   whether it beats AVX2 prefix there is unmeasured.
7. **Measure GHASH's share** of a VBMI packet on the runner. On Zen 3+,
   `vpclmul` now takes about 400 of the 9,000 cycles of an AVX2 packet, and
   the VBMI cipher is 1.8 times faster than AVX2, so GHASH is likely under
   10% of a VBMI packet. Stitching can at best hide that share.
8. **A 512-bit VPCLMULQDQ GHASH** with 16 blocks per reduction would need
   16 stored powers (256 more bytes of key context) and AVX-512. A packet
   has only 88 blocks, so measure step 7 first.
9. **Stitch GHASH into the VBMI kernel**, only if step 7 shows a large share.
   The Skylake result above came from the AVX2 kernel, where GHASH's share
   is smaller, so measure again rather than rely on it.
10. **Copy-free VBMI S-box** on real Ice Lake hardware, where the model
   predicts a gain.
11. **Register copies and spills on NEON.** With the current S-box, Clang
   18's `sha3-wide` round loop still has about 47 register copies and 50
   stack loads and stores per round of 705 instructions. With EOR3,
   Clang's kernel takes 7–9% fewer cycles than GCC 16's on the X4 and A720;
   without it, GCC is 2% faster on the A76. Hand-scheduled assembly is the
   remaining option.
12. **SVE2.** The Find X8 has SVE2, but its vector length is probably 128
   bits (not readable from the shell), the same as NEON. SVE2's TBL with
   two registers and BCAX add nothing over the NEON forms used here, so
   SVE2 only helps on cores with longer vectors, such as Neoverse V1 (256
   bits), which needs that hardware.
13. **XTS: tweaks in SIMD registers.** `mkv_microbench` times XTS per
   512- and 4,096-byte sector, the data units of disk encryption: with
   `x86-avx2` on Zen 3+, 3,490 and 22,500 cycles to encrypt and 3,600 and
   23,800 to decrypt, about 88 cycles per block against 78 for ECB. The
   tweaks of a batch are generated in two 64-bit general registers, about
   5 cycles per block; the Linux XTS code multiplies a whole vector of
   tweaks by x^4 or x^8 with one carryless multiply. Not tried: it would
   save a few percent of a 4 KiB unit at most.
14. **AVX-512 VBMI for 512-byte sectors.** A sector of 32 blocks fills half
   of the 64-block VBMI batch; `encrypt_units` fills whole batches for
   requests of two sectors or more, but single-sector calls do not. Needs
   AVX-512 hardware to measure, like step 5.
