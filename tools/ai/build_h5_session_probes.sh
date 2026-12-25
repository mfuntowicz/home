#!/bin/sh
# H5.2C / H5.2F: cross-compile only. Never reuse an earlier host or skeleton.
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
"$clang" --version | grep -q '443d69222de81c39c48b8167acb5fafb6f9affdd' || { echo 'require pinned Hexagon LLVM' >&2; exit 1; }
unset HMX_CONTEXT_OBJ H5_MAPPING
cd "$root"
"$zig" build-exe -target aarch64-linux-gnu -mcpu cortex_a78c -O fast -lc -dynamic -fllvm -flld \
    --dep mapped_model --dep plan --dep ops -Mroot=tools/ai/hmx_session.zig \
    -target aarch64-linux-gnu -mcpu cortex_a78c -O fast -Mmapped_model=src/engine/hmx_mapping.zig \
    -target aarch64-linux-gnu -mcpu cortex_a78c -O fast -Mplan=src/engine/plan.zig \
    -target aarch64-linux-gnu -mcpu cortex_a78c -O fast -Mops=src/engine/ops.zig \
    -femit-bin="$out/hmx_session"
H5_SESSION=1 tools/ai/build_hexagon_hmx_probe.sh "$out"
set -- tools/ai/h5_session_runner.py tools/ai/h5_session.py tools/ai/h5_mapping.py \
       tools/ai/h5_timer_runner.py tools/ai/h5_timer_gate.py tools/ai/h5_profile_analyze.py
cp -- "$@" "$out/"
{
    "$zig" version
    "$clang" --version
    echo 'aarch64-linux-gnu cortex_a78c ReleaseFast / hexagonv75 +hvx128 +hmx HOME_HMX_MAPPING HOME_HMX_SESSION'
    sha256sum "$zig" "$clang" tools/ai/build_h5_session_probes.sh tools/ai/build_hexagon_hmx_probe.sh \
        tools/ai/hmx_session.zig tools/ai/hmx_session_wire.zig tools/ai/hmx_session_plan.zig tools/ai/hmx_probe.zig "$@" \
        tools/ai/v75_s0_silu.py tools/ai/fixtures/v75/s0_silu.json tools/ai/fixtures/v75/mnn/LICENSE.txt \
        tools/ai/hmx_ffn.zig tools/ai/h5_ffn_numeric.py tools/ai/test_h5_ffn_device.py src/engine/ops.zig \
        src/engine/plan.zig src/engine/hmx_mapping.zig src/engine/hmx_prefill.zig src/engine/gguf.zig \
        src/engine/lfm3_omni_config.zig dsp/hexagon/hmx/hmx_probe.c dsp/hexagon/hmx/hmx_gemm.c dsp/hexagon/hmx/*.h
    cd "$out"
    sha256sum hmx_session libhome_hmx_probe.so
} > "$out/h5-session-build.txt"
