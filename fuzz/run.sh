#!/bin/sh
# SPDX-FileCopyrightText: 2026 The mkv-crypto contributors
# SPDX-License-Identifier: MIT
# Runs the libFuzzer targets of a build configured with MKV_BUILD_FUZZERS.
#
#   fuzz/run.sh [options] BUILD_DIR [TARGET...]
#
# Targets are the names in fuzz/corpus (gcm, blocks); the default is all of
# them. Each target fuzzes from its seed corpus fuzz/corpus/TARGET and keeps
# new inputs in BUILD_DIR/fuzz-corpus/TARGET; failing inputs go to
# BUILD_DIR/fuzz-artifacts.
#
#   -t SECONDS  fuzzing time per target (default 60)
#   -j JOBS     parallel jobs with libFuzzer's fork mode (default: all CPUs)
#   --replay    replay the seed and working corpora once instead of fuzzing
#   --sde       replay under Intel SDE's Sapphire Rapids model ($SDE, or
#               sde64 on PATH), requiring the GFNI, AVX-512 VBMI and
#               VPCLMULQDQ backends; fuzzing under SDE runs at about one
#               input per second, so it only replays
#   --merge     after fuzzing, add the working inputs that reach new
#               coverage edges to the seed corpus
set -eu

seconds=60
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
mode=fuzz
merge=no
while [ $# -gt 0 ]; do
    case $1 in
    -t) seconds=$2; shift 2 ;;
    -j) jobs=$2; shift 2 ;;
    --replay) mode=replay; shift ;;
    --sde) mode=sde; shift ;;
    --merge) merge=yes; shift ;;
    -h | --help) sed -n '3,21s/^# \{0,1\}//p' "$0"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) break ;;
    esac
done
[ $# -ge 1 ] || { echo "usage: $0 [options] BUILD_DIR [TARGET...]" >&2; exit 2; }
build=$1
shift
source_dir=$(cd "$(dirname "$0")/.." && pwd)
[ $# -gt 0 ] || set -- $(ls "$source_dir/fuzz/corpus")

# libFuzzer's fork mode itself leaks; see lsan_suppressions.txt.
export LSAN_OPTIONS="suppressions=$source_dir/fuzz/lsan_suppressions.txt${LSAN_OPTIONS:+:$LSAN_OPTIONS}"
mkdir -p "$build/fuzz-artifacts"

for target in "$@"; do
    binary=$build/mkv_fuzz_$target
    seeds=$source_dir/fuzz/corpus/$target
    work=$build/fuzz-corpus/$target
    [ -x "$binary" ] || { echo "missing $binary: configure with -DMKV_BUILD_FUZZERS=ON" >&2; exit 2; }
    mkdir -p "$work"
    echo "== $target ($mode)" >&2
    case $mode in
    fuzz)
        "$binary" -fork="$jobs" -max_total_time="$seconds" \
            -artifact_prefix="$build/fuzz-artifacts/$target-" "$work" "$seeds"
        if [ $merge = yes ]; then
            "$binary" -merge=1 -use_counters=0 "$seeds" "$work"
        fi
        ;;
    replay)
        "$binary" -runs=0 "$seeds" "$work"
        ;;
    sde)
        # LeakSanitizer's scan at exit takes minutes under emulation.
        MKV_FUZZ_REQUIRE=${MKV_FUZZ_REQUIRE:-"x86-gfni x86-avx512-vbmi x86-vpclmul"} \
            ASAN_OPTIONS="detect_leaks=0${ASAN_OPTIONS:+:$ASAN_OPTIONS}" \
            "${SDE:-sde64}" -spr -- "$binary" -runs=0 "$seeds" "$work"
        ;;
    esac
done
