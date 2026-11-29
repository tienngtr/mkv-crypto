# Benchmarking

Install the OpenSSL development headers to enable the optional benchmark.
Run the commands from the repository root. When using `add_subdirectory`
from another project, set `MKV_BUILD_BENCHMARK=ON` in the parent project.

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
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DMKV_BUILD_BENCHMARK=ON
cmake --build build --parallel
build/mkv_bench 14263 > results.csv
```

## Packet benchmarks

Use `--packet` to measure 1,400-byte packets with 12 bytes of AAD. The
default uses `x86-avx2-prefix` with `x86-pclmul` and `x86-vpclmul` where
available. The CSV reports sealing, valid opens, forged-tag rejection, and
opens that construct and destroy the key context on every iteration. Use the
same seed and CPU for the default and fast-reject builds. The individual
trials use elapsed time.

```sh
cmake -S . -B build-fast -DCMAKE_BUILD_TYPE=Release -DMKV_BUILD_BENCHMARK=ON \
  -DMKV_GCM_FAST_REJECT=ON
cmake --build build-fast --parallel
taskset -c 3 build/mkv_bench --packet 14263 > packet-default.csv
taskset -c 3 build-fast/mkv_bench --packet 14263 > packet-fast-reject.csv
```

Repeat `--cipher` to interleave several backends in one run. Use `--hash`
to hold the GHASH backend fixed. Explicit selections must be available on
the CPU. Run timing comparisons natively on a host with the requested features.

```sh
taskset -c 3 build/mkv_bench --packet \
  --cipher x86-avx2-prefix --cipher x86-gfni --cipher x86-avx512-vbmi \
  --hash x86-pclmul 14263 > packet-ciphers.csv
```

## Recorded results

The Ryzen 7 PRO 6850HS results come from a single-worker Linux run pinned with
`taskset -c 3`, using GCC 16.2.1 and OpenSSL 4.1.0. The run used seed 14263
and six trials per case with at least 35 ms per trial.
The CSV predates the backend renames: `scalar` is now `portable`, and the
other names gained an `x86-` prefix (`vbmi` became `x86-avx512-vbmi`).
[Ryzen 7 PRO 6850HS results (CSV)](../../bench/ryzen-6850hs.csv)

## Hosted runner benchmarks

The manually triggered [Benchmark workflow](../../.github/workflows/benchmark.yml)
runs the packet benchmark, the record benchmark or both on a GitHub-hosted
x86-64 runner. It interleaves every x86 cipher the runner supports, for the
default and fast-reject builds. The run summary shows the medians, and the
artifact holds the CSV files and the runner's `lscpu` output.

```sh
gh workflow run benchmark.yml -f workload=packet -f seed=14263
```

Runner CPUs differ between runs and share their host with other VMs. Use
the results to rank backends within one run, such as the GFNI and AVX-512
VBMI ciphers on runners that have them. Do not compare them across runs or
with the recorded results above.
