#!/bin/bash
# cc-rs and CMake need a single executable path for each compiler.
set -euo pipefail
case ${0##*/} in
    zig-c++) driver=c++ ;;
    *) driver=cc ;;
esac

# cc-rs recognizes Clang and adds Rust's four-component target spelling.
# Give Zig just its own triple, including for CMake's compiler probes.
args=()
for arg; do
    case $arg in
        --target=aarch64-unknown-linux-musl|--target=aarch64-linux-musl) continue ;;
        # Zig accepts jitterentropy's -U directly, not via -Wp. Leave lists intact.
        -Wp,-U?*) [[ $arg == -Wp,-U*,* ]] || arg=${arg#-Wp,} ;;
    esac
    args+=("$arg")
done
# AWS-LC builds jitterentropy at -O0. Keep Zig's UB checks, but emit
# target traps: rust-lld, not Zig, performs the final link.
exec "$ZIG" "$driver" -target aarch64-linux-musl -fsanitize-trap=undefined \
    "-ffile-prefix-map=$TMPDIR=/build" "${args[@]}"
