# Benchmarking

Install the OpenSSL development headers to enable the optional benchmark.
Run the commands from the repository root. When using `add_subdirectory`
from another project, set `MKV_BUILD_BENCHMARK=ON` in the parent project.

## OpenSSL comparison

The benchmark compares all supported cipher/hash pairs with OpenSSL AES-256-GCM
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

Use `--packet` to measure 1,400-byte packets with 12 bytes of AAD. The default
uses the AVX2 prefix cipher with PCLMUL and VPCLMUL where available. The CSV
reports sealing, valid opens, forged-tag rejection, and opens that construct
and destroy the key context on every iteration. Use the same seed and CPU
for the default and fast-reject builds. The individual trials use elapsed time.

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
  --cipher avx2-prefix --cipher gfni --cipher vbmi --hash pclmul 14263 > packet-ciphers.csv
```

## Recorded results

The Ryzen 7 PRO 6850HS results come from a single-worker Linux run pinned with
`taskset -c 3`, using GCC 16.2.1 and OpenSSL 4.1.0. The run used seed 14263
and six trials per case with at least 35 ms per trial.
[Ryzen 7 PRO 6850HS results (CSV)](../../bench/ryzen-6850hs.csv)
