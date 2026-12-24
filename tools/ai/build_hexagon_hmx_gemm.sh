#!/bin/sh
# From the repository root: tools/ai/build_hexagon_hmx_gemm.sh zig-out/hmx
# Deploy libhome_hmx_probe.so and hmx_gemm together to one trusted directory.
# On Ventuno: DSP_LIBRARY_PATH="$PWD" ./hmx_gemm fp16 32x32x32
#             DSP_LIBRARY_PATH="$PWD" ./hmx_gemm q8 suite --iterations 5 --json
set -eu
if [ "$#" -gt 1 ]; then
    printf 'usage: %s [output-directory]\n' "$0" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
out=${1:-"$root/zig-out/hmx"}
zig=${ZIG:-"$HOME/.zig/latest/zig"}
# One skeleton for probe methods 2-4, diagnostic GEMM (5) and prefill (6).
# The shared build honors CLANG/ZIG and links without SDK libraries, a CRT or a provider.
HMX_CONTEXT_OBJ= "$root/tools/ai/build_hexagon_hmx_probe.sh" "$out"
"$zig" build-exe "$root/tools/ai/hmx_gemm.zig" -target aarch64-linux-gnu -mcpu=baseline+dotprod+fullfp16 \
    -lc -dynamic -O ReleaseFast -femit-bin="$out/hmx_gemm"
