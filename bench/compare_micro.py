#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
# SPDX-License-Identifier: MIT
"""Compares two mkv_microbench --json results, for example two builds.

Prints the median time per operation (per packet for the batch calls) of
both runs and the change, and the cycles and instructions per operation
where both runs have them. A change smaller than the larger of the two
runs' median absolute percent errors is marked as noise. Cycle and instruction counts vary far less than time, so
prefer them where they exist.
"""
import argparse
import json
import sys


def load(path):
    with open(path) as f:
        return {r["name"]: r for r in json.load(f)["results"]}


def change(old, new):
    return f"{(new / old - 1) * 100:+.1f}%" if old else ""


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("baseline")
    parser.add_argument("candidate")
    args = parser.parse_args()
    old, new = load(args.baseline), load(args.candidate)
    print("| Benchmark | Baseline ns | Candidate ns | Change | Cycles | Instructions |")
    print("|---|---|---|---|---|---|")
    for name, a in old.items():
        b = new.get(name)
        if not b:
            continue
        # The medians are per call; a batch call covers batch operations.
        ta = a["median(elapsed)"] * 1e9 / a["batch"]
        tb = b["median(elapsed)"] * 1e9 / b["batch"]
        noise = max(a["medianAbsolutePercentError(elapsed)"],
                    b["medianAbsolutePercentError(elapsed)"]) * 100
        time_change = change(ta, tb)
        if abs(tb / ta - 1) * 100 < noise:
            time_change += " (noise)"
        counts = []
        for key in ("median(cpucycles)", "median(instructions)"):
            ca, cb = a.get(key, 0) / a["batch"], b.get(key, 0) / b["batch"]
            counts.append(f"{ca:.0f} → {cb:.0f} ({change(ca, cb)})" if ca and cb else "")
        print(f"| {name} | {ta:.1f} | {tb:.1f} | {time_change} | {counts[0]} | {counts[1]} |")


if __name__ == "__main__":
    sys.exit(main())
