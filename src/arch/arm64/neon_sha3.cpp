// SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
// SPDX-License-Identifier: MIT
// The NEON kernels with EOR3, for processors with FEAT_SHA3. Compiled with
// -march=armv8.2-a+sha3; call only after runtime detection.
#define MKV_NEON_ISA sha3
#include "arch/arm64/neon_kernels.inc"
