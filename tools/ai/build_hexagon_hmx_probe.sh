#!/bin/sh
# Usage: tools/ai/build_hexagon_hmx_probe.sh [output-directory]
set -eu
if [ "$#" -gt 1 ]; then
    printf 'usage: %s [output-directory]\n' "$0" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
out=${1:-"$root/zig-out/hexagon"}
clang=${CLANG:-"$HOME/.local/llvm-hexagon/bin/clang"}
zig=${ZIG:-"$HOME/.zig/latest/zig"}
# The default build imports QuRT's HVX lock pair plus weak HAP/CRM runtime
# symbols used by the DSP-side HMX probe. Missing HAP symbols fail closed.
# HMX_CONTEXT_OBJ still links the legacy explicit provider for comparison.
context=${HMX_CONTEXT_OBJ:-}
if [ -n "$context" ] && { [ "${context#/}" = "$context" ] || [ ! -f "$context" ] || [ ! -r "$context" ]; }; then
    printf 'HMX_CONTEXT_OBJ must name a readable, absolute Hexagon PIC object\n' >&2
    exit 2
fi
mkdir -p -- "$out"
tmp=$(mktemp -d -- "$out/home_hmx_probe.XXXXXX")
trap 'rm -f -- "$tmp/hmx_probe.o" "$tmp/hmx_gemm.o"; rmdir -- "$tmp"' EXIT
for src in hmx_probe hmx_gemm; do
    "$clang" --target=hexagon -mcpu=hexagonv75 -mhvx=v75 -mhvx-length=128b -mhmx \
        -std=c11 -ffreestanding -O3 -fPIC -G0 -fno-fast-math -ffp-contract=off \
        -fno-vectorize -fno-slp-vectorize -fvisibility=hidden ${context:+-DHOME_HMX_CONTEXT} \
        ${H5_MAPPING:+-DHOME_HMX_MAPPING} \
        -c "$root/dsp/hexagon/hmx/$src.c" -o "$tmp/$src.o"
done
"$zig" ld.lld -shared -Bsymbolic --hash-style=sysv -z max-page-size=4096 \
    -z norelro --no-rosegment -z separate-loadable-segments \
    -soname libhome_hmx_probe.so -o "$out/libhome_hmx_probe.so" \
    "$tmp/hmx_probe.o" "$tmp/hmx_gemm.o" ${context:+"$context"}
