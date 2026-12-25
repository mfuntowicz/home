#!/bin/sh
# Build a mode-4-only W2 observer in a private source overlay. The measured
# binaries come from build_h5_session_probes.sh on the original checkout.
set -eu
if [ "$#" -ne 1 ]; then
    printf 'usage: %s NEW-DIAGNOSTIC-DIRECTORY\n' "$0" >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/tools/ai" "$work/dsp/hexagon/hmx"
ln -s "$root/src" "$work/src"
ln -s "$root/tools/ai/fixtures" "$work/tools/ai/fixtures"
ln -s "$root/tools/ai/"*.py "$root/tools/ai/"build_h5_session_probes.sh \
    "$root/tools/ai/"build_hexagon_hmx_probe.sh "$work/tools/ai/"
cp "$root/tools/ai/"hmx_session*.zig "$root/tools/ai/hmx_ffn.zig" "$root/tools/ai/hmx_probe.zig" \
    "$root/tools/ai/v75_k1_taps.zig" "$work/tools/ai/"
cp "$root/dsp/hexagon/hmx/"*.h "$root/dsp/hexagon/hmx/"*.c "$work/dsp/hexagon/hmx/"
patch --batch --fuzz=0 -p1 -d "$work" < "$root/tools/ai/v75_k1_diagnostic.patch"
"$work/tools/ai/build_h5_session_probes.sh" "$1"
(cd "$root" && sha256sum tools/ai/build_v75_k1_diagnostic.sh tools/ai/v75_k1_diagnostic.patch \
    tools/ai/v75_k1_taps.zig) >> "$1/h5-session-build.txt"
