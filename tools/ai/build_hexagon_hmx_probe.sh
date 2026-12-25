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
# Only the standalone primitive probe supplies the separately compiled IEEE TU.
s1=${V75_S1_OBJ:-}
if [ -n "$s1" ] && { [ "${s1#/}" = "$s1" ] || [ ! -f "$s1" ] || [ ! -r "$s1" ]; }; then
    printf 'V75_S1_OBJ must name a readable, absolute Hexagon PIC object\n' >&2
    exit 2
fi
mkdir -p -- "$out"
tmp=$(mktemp -d -- "$out/home_hmx_probe.XXXXXX")
trap 'rm -f -- "$tmp/hmx_probe.o" "$tmp/hmx_gemm.o" "$tmp/session_plan.bc" "$tmp/session_plan.o" "$tmp/v75_s2_tables.inc"; rmdir -- "$tmp"' EXIT
session_plan=
if [ -n "${H5_SESSION:-}" ]; then
    H5_MAPPING=1
    session_plan="$tmp/session_plan.o"
    # One canonical learned8 table source. No Python or MNN on the target.
    python3 -B - "$root/tools/ai" > "$tmp/v75_s2_tables.inc" <<'PY'
import json, struct, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import v75_s0_silu as s0
fixture = Path(s0.__file__).resolve().parent / "fixtures/v75/s0_silu.json"
images = s0.validate_provenance(json.loads(fixture.read_bytes())["mnn"])
for name in ("index_lut", "slope", "bias"):
    print("{" + ",".join(map(hex, struct.unpack("<32I", images[name]))) + "},")
PY
    # Zig 0.17.1's Hexagon machine pipeliner loads SHA-256 schedule words
    # before the preceding iteration stores them. Lower the optimized IR
    # with that pass disabled for the registration verifier alone.
    "$zig" build-obj -target hexagon-freestanding-none -mcpu hexagonv75 -O fast -fPIC -fllvm \
        -fno-stack-protector --dep plan -Mroot="$root/tools/ai/hmx_session_plan.zig" \
        -target hexagon-freestanding-none -mcpu hexagonv75 -O fast -Mplan="$root/src/engine/plan.zig" \
        -fno-emit-bin -femit-llvm-bc="$tmp/session_plan.bc"
    "$zig" cc -target hexagon-freestanding-none -mcpu=hexagonv75 -O3 -fPIC -G0 -fno-stack-protector \
        -Xclang -disable-llvm-passes -mllvm -enable-pipeliner=false \
        -c "$tmp/session_plan.bc" -o "$session_plan"
fi
for src in hmx_probe hmx_gemm; do
    "$clang" --target=hexagon -mcpu=hexagonv75 -mhvx=v75 -mhvx-length=128b -mhmx \
        -std=c11 -ffreestanding -O3 -fPIC -G0 -fno-fast-math -ffp-contract=off \
        -fno-vectorize -fno-slp-vectorize -fvisibility=hidden ${context:+-DHOME_HMX_CONTEXT} \
        ${H5_MAPPING:+-DHOME_HMX_MAPPING} ${H5_SESSION:+-DHOME_HMX_SESSION} \
        ${s1:+-DHOME_V75_S1} -I"$tmp" \
        -c "$root/dsp/hexagon/hmx/$src.c" -o "$tmp/$src.o"
done
"$zig" ld.lld -shared -Bsymbolic --hash-style=sysv -z max-page-size=4096 \
    -z norelro --no-rosegment -z separate-loadable-segments \
    -soname libhome_hmx_probe.so -o "$out/libhome_hmx_probe.so" \
    "$tmp/hmx_probe.o" "$tmp/hmx_gemm.o" ${context:+"$context"} ${session_plan:+"$session_plan"} ${s1:+"$s1"}
