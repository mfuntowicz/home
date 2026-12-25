#!/bin/sh
# H5.2B: compile, never run cross-target artifacts. Require a new directory.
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
[ "$("$zig" version)" = 0.17.1 ] || { echo 'require Zig 0.17.1' >&2; exit 1; }
"$clang" --version | grep -q '443d69222de81c39c48b8167acb5fafb6f9affdd' || { echo 'require pinned Hexagon LLVM 443d69222de8' >&2; exit 1; }
unset HMX_CONTEXT_OBJ H5_MAPPING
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
    --dep mapped_model -Mroot=tools/ai/hmx_mapping.zig \
    -target aarch64-linux-gnu -mcpu cortex_a78c -O fast -Mmapped_model=src/engine/hmx_mapping.zig \
    -femit-bin="$out/hmx_mapping"
H5_MAPPING=1 tools/ai/build_hexagon_hmx_probe.sh "$out"
cp -- tools/ai/h5_mapping_runner.py tools/ai/h5_mapping.py tools/ai/h5_timer_runner.py \
    tools/ai/h5_timer_gate.py tools/ai/h5_profile_analyze.py "$out/"
{
    "$zig" version
    "$clang" --version
    echo 'aarch64-linux-gnu cortex_a78c ReleaseFast / hexagonv75 +hvx128 +hmx HOME_HMX_MAPPING'
    sha256sum "$zig" "$clang" build.zig tools/ai/build_h5_mapping_probes.sh tools/ai/build_hexagon_hmx_probe.sh \
        tools/ai/hmx_mapping.zig tools/ai/hmx_probe.zig tools/ai/h5_mapping_runner.py tools/ai/h5_mapping.py \
        tools/ai/h5_timer_runner.py tools/ai/h5_timer_gate.py tools/ai/h5_profile_analyze.py \
        src/engine/hmx_mapping.zig src/engine/hmx_prefill.zig src/engine/gguf.zig src/engine/lfm3_omni_config.zig \
        dsp/hexagon/hmx/hmx_probe.c dsp/hexagon/hmx/hmx_gemm.c dsp/hexagon/hmx/*.h
    cd "$out"
    sha256sum omni-bench hmx_mapping libhome_hmx_probe.so
} > "$out/h5-mapping-build.txt"
