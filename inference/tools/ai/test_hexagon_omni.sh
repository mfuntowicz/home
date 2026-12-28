#!/bin/sh
# Usage: sh tools/ai/test_hexagon_omni.sh GENERATED-DIRECTORY
set -eu
if [ "$#" -ne 1 ]; then
    printf 'usage: sh %s GENERATED-DIRECTORY\n' "$0" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
dsp="$root/dsp/hexagon/omni"
generated=$(CDPATH= cd -- "$1" && pwd)
cc=${CC:-cc}
tmp=$(mktemp -d -- "${TMPDIR:-/tmp}/home_omni_test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

# Only the machine instructions are simulated; compile the DSP schedules directly.
compile() {
    "$cc" -std=c11 -O2 -ffp-contract=off -I"$dsp" -I"$generated" "$@"
}
fixture() {
    src=$1
    shift
    compile "$@" "$tmp/ops.o" "$root/tools/ai/omni_${src}_test.c" -lm -o "$tmp/$src"
    "$tmp/$src"
}

compile -c "$root/tools/ai/omni_test_ops.c" -o "$tmp/ops.o"
compile -c "$dsp/gemm.c" -o "$tmp/gemm.o"
compile -c "$dsp/ffn.c" -o "$tmp/ffn.o"
fixture gemm "$tmp/gemm.o" "$tmp/ffn.o"
fixture flash "$dsp/flash.c"
fixture ffn "$tmp/ffn.o" "$tmp/gemm.o"
fixture int8 "$dsp/int8.c"
