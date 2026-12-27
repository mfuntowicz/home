#!/bin/sh
# Usage: sh tools/ai/build_hexagon_omni.sh OUTPUT-DIRECTORY
set -eu
if [ "$#" -ne 1 ]; then
    printf 'usage: sh %s OUTPUT-DIRECTORY\n' "$0" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
dsp="$root/dsp/hexagon/omni"
clang=${CLANG:-"$HOME/.local/llvm-hexagon/bin/clang"}
zig=${ZIG:-"$HOME/.zig/latest/zig"}
mkdir -p -- "$1"
out=$(CDPATH= cd -- "$1" && pwd)
tmp=$(mktemp -d -- "$out/home_omni.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

# Generate all DSP inputs with one native executable, even for a cross build.
"$zig" build-exe "$root/src/engine/omni_generate.zig" -O fast -femit-bin="$tmp/omni-generate"
"$tmp/omni-generate" > "$tmp/omni_model.h"
"$tmp/omni-generate" --exp > "$tmp/omni_exp.inc"
"$tmp/omni-generate" --silu > "$tmp/omni_silu.inc"

for src in ops gemm ffn flash int8 int8_quant int8_pack int8_mma workers runtime skel; do
    case "$src" in
        # IEEE HVX for binary16 products and binary16/binary32 conversions.
        ops|flash|int8|int8_quant|int8_pack|int8_mma) set -- -mhvx-ieee-fp ;;
        # Control and thread startup code also runs before taking the HVX lock.
        workers|runtime|skel) set -- -fno-vectorize -fno-slp-vectorize ;;
        *) set -- ;;
    esac
    "$clang" --target=hexagon -mcpu=hexagonv75 -mhvx=v75 -mhvx-length=128b -mhmx \
        -std=c11 -ffreestanding -fvisibility=hidden -O3 -fPIC -G0 -fno-stack-protector \
        -fno-fast-math -ffp-contract=off "$@" -I"$tmp" -I"$dsp/../hmx" \
        -c "$dsp/$src.c" -o "$tmp/$src.o"
done

lib=libhome_omni_skel.so
"$zig" ld.lld -shared -Bsymbolic --hash-style=sysv -z max-page-size=4096 \
    -z norelro --no-rosegment -z separate-loadable-segments \
    -soname "$lib" -o "$tmp/$lib" \
    "$tmp/ops.o" "$tmp/gemm.o" "$tmp/ffn.o" "$tmp/flash.o" \
    "$tmp/int8.o" "$tmp/int8_quant.o" "$tmp/int8_pack.o" "$tmp/int8_mma.o" \
    "$tmp/workers.o" "$tmp/runtime.o" "$tmp/skel.o"
mv -- "$tmp/omni_model.h" "$tmp/omni_exp.inc" "$tmp/omni_silu.inc" "$tmp/$lib" "$out/"
