# Benchmarking

Set `MKV_BUILD_BENCHMARK=ON` to build the benchmark. With the OpenSSL
development headers installed, it also compares with OpenSSL AES-256-GCM;
without them, as in Android NDK builds, it measures MKV Crypto only. Run the
commands from the repository root. When using `add_subdirectory` from
another project, set `MKV_BUILD_BENCHMARK=ON` in the parent project.

## OpenSSL comparison

The benchmark compares all supported cipher/GHASH pairs with OpenSSL AES-256-GCM
for 64 B, 511 B, 512 B, 1 KiB, 1,200 B, 16 KiB and 256 KiB records. Each randomized
trial order is paired with its reverse. The program records the seed on stderr
and emits medians and individual trial times as CSV on stdout. Key setup stays
outside the timed interval. Timed sealing includes nonce increments and
per-record CTR prefix preparation. Timed opening includes tag verification.
The OpenSSL benchmark uses EVP's usual streaming decrypt API and discards the
output buffer if verification fails.

```sh
cmake --preset bench
cmake --build --preset bench --parallel
build-bench/mkv_bench 14263 > results.csv
```

## Packet benchmarks

Use `--packet` to measure 1,400-byte packets with 12 bytes of AAD, or
`--size BYTES` for another packet size. The default uses the automatically
selected cipher with every available accelerated GHASH. The CSV reports
sealing, valid opens, forged-tag rejection, opens that construct and destroy
the key context on every iteration, and `seal_many` and `open_many` calls of
64 packets, timed per packet. Their 64 output buffers can exceed the L1
cache for large packets, where the single-packet cases reuse one buffer. Use the
same seed and CPU for the default and fast-reject builds. The individual
trials use elapsed time.

```sh
cmake --preset bench -B build-bench-fast -DMKV_GCM_FAST_REJECT=ON
cmake --build build-bench-fast --parallel
taskset -c 3 build-bench/mkv_bench --packet 14263 > packet-default.csv
taskset -c 3 build-bench-fast/mkv_bench --packet 14263 > packet-fast-reject.csv
```

Repeat `--cipher` to interleave several backends in one run. Use `--hash`
to hold the GHASH backend fixed. Explicit selections must be available on
the CPU. Run timing comparisons natively on a host with the requested features.

```sh
taskset -c 3 build-bench/mkv_bench --packet \
  --cipher x86-avx2 --cipher x86-gfni --cipher x86-avx512-vbmi \
  --hash x86-pclmul 14263 > packet-ciphers.csv
```

## Microbenchmarks

`mkv_microbench` times single operations with
[nanobench](https://github.com/martinus/nanobench), which CMake fetches for
benchmark builds:

- key setup, and seal, open and rejection of 16- to 1,400-byte packets;
- `seal_many` and `open_many`, per packet;
- GMAC, raw CTR, and ECB encryption and decryption of the same sizes;
- XTS encryption and decryption of 512- and 4,096-byte sectors, the data
  units of disk encryption, and of requests of consecutive sectors: 8 of
  512 bytes (a random 4 KiB access) and 32 of 4,096 bytes (128 KiB
  sequential).

It uses the automatically selected implementations unless `--cipher` and
`--hash` name others; the other modes use the same ones. On Linux,
including Android over `adb shell`, it also reports cycles and
instructions per operation where perf events are allowed
(`perf_event_paranoid` of 2 or less); elsewhere it reports time only.

```sh
taskset -c 3 build-bench/mkv_microbench --json before.json
# rebuild with the change
taskset -c 3 build-bench/mkv_microbench --json after.json
bench/compare_micro.py before.json after.json
```

The comparison lists time, cycles and instructions per operation and marks
time changes within nanobench's error estimate as noise. Cycle counts are
the most reliable signal: on the laptop and the Pixel 5a they repeat within
a fraction of a percent while time varies by several percent. Instruction
counts also catch changes on machines without cycle counters, but fewer
instructions do not always mean fewer cycles.

## Kernel cycle estimates

`bench/kernel_cycles.py` estimates the cycles per block of single x86 CTR
kernels on CPUs you do not have. It traces one kernel call under
[Intel SDE](https://www.intel.com/content/www/us/en/download/684897/intel-software-development-emulator.html),
removes the control flow and runs the dynamic instruction stream through
`llvm-mca` for each CPU model. The benchmark build includes the
`mkv_kernel_cycles` driver it traces.

```sh
cmake --build --preset bench --target mkv_kernel_cycles
SDE=/opt/intel-sde/sde64 bench/kernel_cycles.py build-bench/mkv_kernel_cycles \
  --cpu graniterapids --cpu znver4 --kernel avx2-prefix --kernel vbmi
```

The estimates assume L1 hits and perfect branch prediction, and llvm-mca's
CPU models are approximate. On a Ryzen 7 PRO 6850HS (Zen 3+), the `znver3`
estimates were 12–15% below measured cycles for the SSSE3 and AVX2 kernels,
and they missed a 10% AVX2 gain from scheduling four words at a time. Use
them to rank variants and to find the bottleneck (`llvm-mca
-bottleneck-analysis` on a file kept with `--keep`), then confirm on real
hardware. For kernels the host supports, count cycles directly:

```sh
perf stat -e cycles:u build-bench/mkv_kernel_cycles avx2-prefix 300000
```

Divide by the call count and the block count that the driver prints. The
`pclmul`, `vpclmul` and, on AArch64, `pmull` kernels hash the 88 ciphertext
blocks of a 1,400-byte packet, and the `expand-*` kernels run the key
schedule once. On AArch64 the driver also has the `block`,
`neon` and `neon-wide` kernels, the 2- to 6-block `neon-N` kernels, and the
same kernels with EOR3 as `sha3-block`, `sha3`, `sha3-wide` and `sha3-N`,
which need FEAT_SHA3. In an
[Android build](build-and-test.md#testing-other-targets-locally) configured
with `-DMKV_BUILD_BENCHMARK=ON`, Android's `simpleperf` counts their cycles
on a phone, here pinned to CPU 7:

```sh
adb push build-android-arm64/mkv_kernel_cycles /data/local/tmp/
adb shell taskset 80 simpleperf stat -e cpu-cycles:u \
  /data/local/tmp/mkv_kernel_cycles neon-wide 100000
```

Repeated runs of the same build agreed within 0.1 cycles per block on a
Pixel 5a, which makes them a better guide than packet timings, which varied
by a few percent between runs.

## Recorded results

The Ryzen 7 PRO 6850HS (Zen 3+) results come from `build-bench/mkv_bench
14263` at commit `268c253` (December 2026), pinned with `taskset -c 3`, using
GCC 16.2.1 and OpenSSL 4.1.0: six trials per case of at least 35 ms each.
The CPU has no GFNI or AVX-512, so the fastest cipher is `x86-avx2`. With
the browser closed, trials spread about 1% around their median, and a
second run's medians agreed within 1.5%. Against the first recorded run
(November 2026), the fastest MKV-128 pair sealed 64-byte records 58%
faster, 1,200-byte records 26% faster and 16 KiB records 28% faster, while
OpenSSL stayed within 2%.
[Ryzen 7 PRO 6850HS results (CSV)](../../bench/ryzen-6850hs.csv)

## Hosted runner benchmarks

The manually triggered [Benchmark workflow](../../.github/workflows/benchmark.yml)
runs the packet benchmark, the record benchmark or both on GitHub-hosted
x86-64 Linux and Apple Silicon macOS runners. On x86-64 it interleaves every
x86 cipher the runner supports; on macOS, NEON and the portable cipher. Both
jobs cover the default and fast-reject builds. The run summary shows the
medians, and each job's artifact holds its CSV files, the microbenchmark
results (`micro.json` and `micro.md`) and a description of the runner's
CPU. The macOS job cannot pin the benchmark to a core.

```sh
gh workflow run benchmark.yml -f workload=packet -f seed=14263
```

Runner CPUs differ between runs and share their host with other VMs. Use
the results to rank backends within one run, such as the GFNI and AVX-512
VBMI ciphers on runners that have them. Do not compare them across runs or
with the recorded results above.
