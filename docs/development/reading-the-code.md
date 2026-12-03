# Reading the code

This guide maps the MKV-128 specification and the standard techniques
onto the code. Read it before [backends](backends.md), which covers the
implementations one by one, and [performance work](performance.md), which
records the measurements behind them. Section numbers (§) refer to the
[Internet-Draft](../draft-nbcuong-mkv-block-cipher-00.txt); see the
[references](../README.md) for its known errors.

## Following a call

A call such as `Gcm::seal` passes through four layers:

1. **Public classes** in [`include/mkv/`](../../include/mkv/) check sizes
   and hold an opaque key context
   ([`src/common/storage.hpp`](../../src/common/storage.hpp)).
2. **Modes** in [`src/gcm/`](../../src/gcm/) and [`src/raw/`](../../src/raw/)
   implement GCM, GMAC, CTR, ECB and XTS. They see the block cipher only
   through a `CipherEngine`, so the tests also run them with AES.
3. **The engine interface** in [`src/engine/engine.hpp`](../../src/engine/engine.hpp)
   lists an implementation's block functions and batches with their costs,
   and a CTR plan chosen from those costs.
4. **Backends** in [`src/arch/`](../../src/arch/) fill a key schedule, an
   engine and the GHASH powers for one instruction set
   ([`src/arch/dispatch.hpp`](../../src/arch/dispatch.hpp)).

## MKV-128 in specification terms

The 16-byte state is four 32-bit words, the specification's sub-states
X₀..X₃; word w is bytes 4w to 4w + 3. With a 256-bit key there are nine
rounds (§2.2.5), each

> AddRoundKey RK₂ᵣ → SubCells → MixWords → AddRoundKey RK₂ᵣ₊₁ → SubCells → XWords

and a final AddRoundKey with RK₁₈ (the specification's K_post). RK₂ᵣ and
RK₂ᵣ₊₁ are the halves K_r⁰ and K_r¹ of the round key K_r. A `Schedule` holds
RK₀..RK₁₈, so "round key i" in the code means RKᵢ.

| Step | What it does | Portable code | SIMD batches | SIMD single blocks |
|---|---|---|---|---|
| SubCells (§2.4.1) | `sbox` on every byte | `sbox` on bitsliced planes | `Ops::substitute` | `substitute`, `sbox` |
| MixWords (§2.4.3) | Rotates word w to start at its byte w, then multiplies it by M₄ | Word rotations and four LFSR steps | Plane renaming and four LFSR steps per word, in `round_on_words` | Byte shuffles and four LFSR steps on all words at once |
| XWords (§2.4.5) | Each word becomes the XOR of the other three | `xwords` | `xwords`, or `xwords_keyed` with the next key | Word shuffles |
| Whole round | | `round`, `quad_round` | `round_on_all_words` then `xwords` | `round_function` |
| Inverse round | | `inverse_round`, `inverse_quad_round` | `inverse_round_on_all_words` | `inverse_round_function` |

`round_on_words` and `round_before_xwords` are the steps up to XWords, which
work on each word separately; only XWords mixes the words.

The key schedule (§2.5) derives each pair of round keys with two rounds
whose only key is a constant. [`expand`](../../src/mkv128/key_schedule.cpp)
runs two independent derivations per call of a `DoubleRound` function, which
each backend provides (`portable_double_round`, `ssse3_double_round`, ...).

### The S-box

The specification gives S as a table (`spec_sbox` in
[`tests/mkv128_test.cpp`](../../tests/mkv128_test.cpp)). It is built from
GF(16) arithmetic modulo x⁴ + x + 1 on the two nibbles, which the code uses
instead of the table: with h and l the high and low nibbles, the output
nibbles are h⁸l¹¹ and h¹¹l, with special cases for a zero nibble, plus the
constant 0x01 (`sbox` in [`src/mkv128/mkv128.hpp`](../../src/mkv128/mkv128.hpp)).
x¹⁴ is the inverse in GF(16), and 0 for 0. The implementations compute
these powers in different ways:

| Implementation | Technique |
|---|---|
| Portable | Bitsliced GF(16) multiplication, inversion and squaring with AND and XOR |
| SSSE3, AVX2, NEON, SIMD128 | Logarithm and exponential tables in 16-entry register lookups (PSHUFB, TBL, `i8x16.swizzle`): a product of powers is a sum of logarithms. This is the vector permute approach of Hamburg's vpaes, with log/exp tables in place of its tower-field inversion |
| GFNI | GF(16) embedded in the AES field through the root 0x5c of x⁴ + x + 1; `GF2P8AFFINEINVQB` inverts, affine maps raise to powers of two (Frobenius maps) and convert between the fields |
| AVX-512 VBMI | The whole 256-byte table in four registers, looked up with two two-register byte permutes (`VPERMT2B`) and a blend |

The SIMD S-boxes leave out the constant 0x01. `fold_sbox_constant` moves it
into the next round key instead, which works because both linear layers map
a block of 0x01 bytes to itself.

### MixWords as an LFSR

M₄ is A⁴ for the companion matrix A of the shift register
(s₀, s₁, s₂, s₃) → (s₁, s₂, s₃, s₀ + 2s₁ + s₂ + 3s₃) over GF(2⁸) modulo
x⁸ + x⁵ + x³ + x + 1. A matrix built this way is a **recursive MDS matrix**,
as in the PHOTON and LED ciphers. Every implementation runs the four LFSR
steps instead of the matrix product, with **xtime** (multiplication by 2,
named as in AES) for the doubling; 3s₃ comes out as 2(s₁ + s₃) plus the
other terms. AVX2's `xtime` adds a constant 0x2b to every output to save a
micro-op, and `make_wide_keys` folds the resulting `LfsrOffset` into the
second key of each round.

## Data layouts

| Layout | Where | Description |
|---|---|---|
| Words | Portable linear layers | Four 32-bit words per block; 64-bit words hold two blocks in `portable_pair` |
| Bitsliced nibble planes | Portable S-boxes (`Planes`) | Plane b holds bit b of every low nibble in one half and of every high nibble in the other. **Bitslicing** (Biham, 1997) makes the S-box a fixed sequence of ANDs and XORs on all bytes at once |
| Bitsliced byte planes | `portable_quad` (`Bytes8`) | Plane k holds bit k of the 64 bytes of four blocks, as in BearSSL's `aes_ct64`, so the whole round stays in planes |
| Byte-sliced rows | SIMD batches ([`prefix_planes.hpp`](../../src/arch/prefix_planes.hpp), [`block_planes.hpp`](../../src/arch/block_planes.hpp)) | After a transpose, vector i holds byte i of every block in the batch (16 to 64 blocks). **Byte-slicing** turns MixWords's rotation into renaming vectors and lets one instruction process the same byte of every block |
| Single-block layout | SIMD single blocks and short-run kernels | One block per 128-bit register; MixWords and XWords become byte and word shuffles |
| Wide keys | SIMD batches | Each round-key byte replicated into a 32-bit word, so that a 32-bit broadcast load gives the key vector of one row. Prepared once per packet |

## Techniques by name

| Name in the literature | Code | Notes |
|---|---|---|
| Counter-mode caching (Bernstein and Schwabe, 2008) | `prepare_prefix`, `prefix_ctr` ("prefix", "cached-prefix CTR") | With a 96-bit nonce the counter is word 3 of the input. Words 0..2 of the first round and, after XWords, word 3 of the second depend only on the nonce, so they are computed once per nonce |
| Multi-buffer processing | `LanePacker`, lane batches, `Gcm::seal_many` | Keystream blocks of several nonces in one batch, one nonce per lane |
| Equivalent inverse cipher (FIPS 197 §5.3.5) | `equivalent_inverse_keys` | Moves round keys across XWords so that decryption can merge key additions with XWords, as the forward direction does with three-input XORs |
| Ciphertext stealing (IEEE 1619) | `src/raw/xts.cpp` | XTS data units that end in a partial block |
| Tweak doubling (multiplication by α) | `double_tweak`, `UnitTweaks` | XTS tweaks in IEEE 1619's little-endian order |
| Bit-serial GHASH (SP 800-38D, Algorithm 1) | `portable_ghash` (`Ghash::portable`) | Shift and conditional XOR with masks, no multiplications |
| Integer multiplication with holes (BearSSL `ghash_ctmul64`) | `portable_mul_ghash`, `simd128_ghash` | Keeps every fourth bit so that carries of integer products fall into the gaps, which gives carryless products from integer multipliers |
| Karatsuba multiplication | All multiplying GHASH kernels | Three 64-bit products per 128-bit product, or 27 16-bit products after three levels in `simd128_ghash` |
| Aggregated reduction (Gueron and Kounavis, Intel white paper on carry-less multiplication) | Every GHASH except `Ghash::portable` | Block j of a group of n is multiplied by H^(n − j) and the group is reduced once; the key stores powers of H |
| Byte-reflected GHASH with H·x⁻¹ | [`pclmul_common.hpp`](../../src/arch/x86/pclmul_common.hpp) | After the Linux kernel's `aes-gcm-avx10-x86_64.S`: no bit reversal, with the extra factor of x absorbed into the stored powers |
| Value barrier (as in BoringSSL) | `value_barrier` in [`compiler.hpp`](../../src/common/compiler.hpp) | Hides a value from the optimizer so that constant-time masks stay branch-free |
| Verify before decrypt | `open` in [`seal_open.cpp`](../../src/gcm/seal_open.cpp) | The tag is checked before any plaintext is written; "fast open" takes the tag mask from the same batch as the first keystream blocks |

## Project terms

| Term | Meaning |
|---|---|
| Engine | A `CipherEngine`: one implementation's block function, batches, costs and CTR plan |
| Batch | One call that computes `width` blocks in byte-sliced rows |
| Plan | For each run length, the cheapest mix of batches and single blocks, computed at compile time by dynamic programming over the batch costs (`make_ctr_plan`) |
| Ops | The per-backend struct of vector operations that the shared batch kernels are written against (`PlaneOps`) |
| Folded keys | A schedule after `fold_sbox_constant`, for S-boxes without the 0x01 constant |
| Canonical | A SIMD S-box with the 0x01 constant, used by the key schedule |
| Tag mask | E(J₀), the block XORed onto GHASH's output to form the GCM tag |
