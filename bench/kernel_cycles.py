#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
# SPDX-License-Identifier: MIT
"""Estimates cycles per block of the x86 CTR kernels with llvm-mca.

Traces one call of each kernel under Intel SDE, removes the control flow and
passes the dynamic instruction stream to llvm-mca for each CPU model. The
estimates assume L1 hits and perfect branch prediction. Use them to compare
kernel variants, not as absolute timings.
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile

KERNELS = ["block", "ssse3-prefix", "avx2-prefix", "gfni", "vbmi"]
CPUS = ["graniterapids", "znver4", "icelake-server"]
SKIP = re.compile(r"^(call|ret|jmp|j[a-z]+|nop|endbr64)\b")
# "lea r9, ptr [...]" in SDE output; llvm-mca wants either a size or no "ptr".
BARE_PTR = re.compile(r"(?<!byte |word )ptr \[")
MARK = "addr32 nop"


def trace(sde, chip, binary, kernel, directory):
    """Returns the instructions between the SSC marks and the block count."""
    path = os.path.join(directory, kernel + ".trace")
    result = subprocess.run(
        [sde, "-" + chip, "-debugtrace", "-dt_memory", "0", "-dt_out", path, "--",
         binary, kernel],
        check=True, capture_output=True, text=True)
    blocks = int(result.stdout.split()[-1])
    lines, inside = [".intel_syntax noprefix"], False
    with open(path) as f:
        for line in f:
            if not line.startswith("INS "):
                continue
            text = line.split(None, 3)[3].split("|")[0].strip()
            if text.startswith(MARK):
                if inside:
                    break
                inside = True
                continue
            if inside and not SKIP.match(text):
                lines.append(BARE_PTR.sub("[", text))
    os.remove(path)
    return lines, blocks


def cycles(mca, cpu, source):
    result = subprocess.run([mca, "-mcpu=" + cpu, "-iterations=1", source],
                            capture_output=True, text=True)
    match = re.search(r"Total Cycles:\s+(\d+)", result.stdout)
    return int(match.group(1)) if match else None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binary", help="path to mkv_kernel_cycles")
    parser.add_argument("--kernel", action="append", help="kernel name (repeatable)")
    parser.add_argument("--cpu", action="append", help="llvm-mca CPU model (repeatable)")
    parser.add_argument("--sde", default=os.environ.get("SDE", "sde64"))
    parser.add_argument("--chip", default="gnr", help="SDE CPU, default gnr")
    parser.add_argument("--mca", default="llvm-mca")
    parser.add_argument("--keep", metavar="DIR", help="keep the llvm-mca inputs in DIR")
    args = parser.parse_args()
    kernels, cpus = args.kernel or KERNELS, args.cpu or CPUS

    print("kernel,instructions," + ",".join(cpus))
    with tempfile.TemporaryDirectory() as directory:
        out = args.keep or directory
        os.makedirs(out, exist_ok=True)
        for kernel in kernels:
            lines, blocks = trace(args.sde, args.chip, args.binary, kernel, directory)
            source = os.path.join(out, kernel + ".s")
            with open(source, "w") as f:
                f.write("\n".join(lines) + "\n")
            row = [kernel, str(len(lines) - 1)]
            for cpu in cpus:
                total = cycles(args.mca, cpu, source)
                row.append("" if total is None else f"{total / blocks:.1f}")
            print(",".join(row), flush=True)


if __name__ == "__main__":
    sys.exit(main())
