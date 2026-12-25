#!/bin/sh
# Cross-compile the stock benchmark and H5.2A auxiliaries. Never execute an
# AArch64 binary here, or take an artifact from a previous build directory.
set -eu
if [ "$#" -ne 1 ]; then
    printf 'usage: %s NEW-OUTPUT-DIRECTORY\n' "$0" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
mkdir -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
zig=${ZIG:-"$HOME/.zig/latest/zig"}
clang=${CLANG:-"$HOME/.local/llvm-hexagon/bin/clang"}
unset HMX_CONTEXT_OBJ
cd "$root"
cache=$(mktemp -d -- "$out/stock-cache.XXXXXX")
trap 'rm -rf -- "$cache"' EXIT
"$zig" build build-omni -Dtarget=aarch64-linux-gnu -Dcpu=cortex_a78c -Doptimize=ReleaseFast --cache-dir "$cache"
set -- "$cache"/o/*/omni-bench
if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
    printf 'expected exactly one newly compiled omni-bench\n' >&2
    exit 1
fi
cp -- "$1" "$out/omni-bench"
"$zig" build-exe -target aarch64-linux-gnu -mcpu cortex_a78c -O fast -lc -dynamic -fllvm -flld \
    tools/ai/hmx_calibrate.zig -femit-bin="$out/hmx_calibrate"
"$zig" build-exe -target aarch64-linux-gnu -mcpu cortex_a78c -O fast -lc -dynamic -fllvm -flld \
    --dep engine -Mroot=tools/ai/h5_timer_bench.zig \
    -target aarch64-linux-gnu -mcpu cortex_a78c -O fast -Mengine=src/engine/root.zig \
    -femit-bin="$out/h5_timer_bench"
tools/ai/build_hexagon_hmx_probe.sh "$out"
{
    "$zig" version
    "$clang" --version
    sha256sum "$zig" "$clang" build.zig tools/ai/build_h5_timer_probes.sh tools/ai/build_hexagon_hmx_probe.sh
    cd "$out"
    sha256sum omni-bench hmx_calibrate h5_timer_bench libhome_hmx_probe.so
} > "$out/h5-timer-build.txt"
