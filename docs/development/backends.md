# x86-64 backends

| Component | Minimum hardware | Implementation |
|---|---|---|
| Scalar MKV-128 and GHASH | Baseline x86-64 | Masked GF(16) S-box arithmetic and two-limb bit-serial GHASH |
| `Cipher::ssse3` | SSSE3 | Single-block and 16-block CTR kernels with register shuffles and prefix caching for batches |
| `Cipher::avx2` | SSSE3, AVX2, OS support for YMM state | 32-block CTR kernel, with SSSE3 for short packets and tails |
| `Cipher::avx2_prefix` | Same as `Cipher::avx2` | Adds shared word transformations for the fixed 96-bit counter prefix |
| `Cipher::gfni` | SSSE3, AVX2, GFNI, OS support for YMM state | 32-block cached CTR using GFNI for the S-box and MixWords |
| `Cipher::vbmi` | SSSE3, AVX2, GFNI, AVX-512F, AVX-512BW, AVX-512VBMI, OS support for ZMM and opmask state | 64-block cached CTR with the S-box held in four registers and GFNI for MixWords. Smaller batches use the GFNI and SSSE3 kernels |
| `Hash::pclmul` | SSSE3, PCLMULQDQ | Eight-block folding for long updates and four-block folding for shorter ones |
| `Hash::vpclmul` | AVX2, VPCLMULQDQ, PCLMULQDQ, SSSE3, OS support for YMM state | Two parallel 128-bit lanes for four-block folding. Short updates use the PCLMULQDQ backend |

Cipher and hash dispatch independently. Automatic selection prefers
`Cipher::avx2_prefix` and `Hash::vpclmul` when available. GFNI and VBMI can
be selected explicitly. They passed tests under emulation and still need
real-hardware performance measurements.

A cached CTR batch reuses three nonce-dependent word transformations in its
first round pair and one in its second. Full batches XOR data while writing
blocks out of the SIMD registers. Sealing can compute the tag mask from a
spare counter lane. Opening verifies the full tag before writing any plaintext.
For AVX2 prefix opens of at least 256 bytes, the default build computes the tag
mask and the first 31 payload keystream blocks in one batch. This speeds up
valid packets and adds work to rejection. The fast-reject variant computes
the tag mask separately and generates payload keystream after authentication
succeeds. All backends use one caller thread. To enable fast rejection, see
[Build variants](build-and-test.md#build-variants).

## Timing properties

The MKV-128 paths use fixed-work arithmetic or register shuffles. Secret values
select bytes within registers and never address tables in memory. GHASH
uses fixed-work masks or carryless multiplication. Tag verification checks
all 16 bytes before branching on authentication success.
