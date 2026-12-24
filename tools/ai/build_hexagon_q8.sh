#!/bin/sh
# Usage: tools/ai/build_hexagon_q8.sh [output-directory]
# Set DSP_LIBRARY_PATH to the trusted, absolute skeleton directory on the board.
# HOME_Q8_HAP=0 omits even the optional weak power imports for older loaders.
set -eu
if [ "$#" -gt 1 ]; then
    printf 'usage: %s [output-directory]\n' "$0" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
out=${1:-"$root/zig-out/hexagon"}
clang=${CLANG:-/usr/bin/clang}
zig=${ZIG:-"$HOME/.zig/latest/zig"}
hap=${HOME_Q8_HAP:-1}
case "$hap" in
    0|1) ;;
    *) printf 'HOME_Q8_HAP must be 0 or 1\n' >&2; exit 2 ;;
esac
mkdir -p -- "$out"
obj=$(mktemp -- "$out/home_q8.XXXXXX.o")
trap 'rm -f -- "$obj"' EXIT
# Only the explicitly locked path may emit HVX instructions.
"$clang" --target=hexagon -mcpu=hexagonv75 -mhvx=v75 -mhvx-length=128b -mhvx-ieee-fp \
    -std=c11 -DHOME_Q8_HAP="$hap" -ffreestanding -O3 -fPIC -G0 -fno-fast-math -ffp-contract=off \
    -fno-vectorize -fno-slp-vectorize -fvisibility=hidden \
    -c "$root/dsp/hexagon/home_q8.c" -o "$obj"
"$zig" ld.lld -shared -Bsymbolic --hash-style=sysv -z max-page-size=4096 \
    -z norelro --no-rosegment -z separate-loadable-segments \
    -soname libhome_q8_skel.so -o "$out/libhome_q8_skel.so" "$obj"
