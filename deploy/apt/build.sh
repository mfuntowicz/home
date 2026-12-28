#!/bin/bash
# Run from the repository root. Building never requires signing or upload credentials.
set -euo pipefail

fail() { echo "build: $*" >&2; exit 1; }
usage() { fail 'usage: bash deploy/apt/build.sh beta|release OUT_DIR [homed|dnsd]'; }
[[ -n ${2:-} ]] || usage
case ${1:-} in
    beta) version_args=(beta) ;;
    release) version_args=(release "${RELEASE_TAG:?set RELEASE_TAG to the release tag}") ;;
    *) usage ;;
esac
step=()
case "$#:${3:-}" in
    2:) products=(homed dnsd) ;;
    3:homed) products=(homed) ;;
    3:dnsd) products=(dnsd); step=(dnsd) ;;
    *) usage ;;
esac

dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
out=$(realpath -m -- "$2")
work=$(mktemp -d /tmp/home-apt-build.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
archive=$work/src
prefix=$work/install
bin=$prefix/bin
mkdir "$work/home" "$archive"

# Use one commit both for the version and the export. Never stage from the
# checkout, its index or previous build outputs, even for the systemd units.
clean=(env -i PATH="$PATH" HOME="$work/home" TMPDIR="$work" LC_ALL=C TZ=UTC GIT_NO_REPLACE_OBJECTS=1)
commit=$("${clean[@]}" git rev-parse --verify 'HEAD^{commit}')
version=$("${clean[@]}" bash "$dir/version.sh" "${version_args[@]}")
[[ $("${clean[@]}" git rev-parse --verify HEAD) == "$commit" ]] || fail 'HEAD changed while resolving the version'
epoch=$("${clean[@]}" git show -s --format=%ct "$commit")
clean+=(SOURCE_DATE_EPOCH="$epoch")
"${clean[@]}" git archive --format=tar "$commit" | "${clean[@]}" tar -x -C "$archive"

if [[ -z ${ZIG:-} && -x $HOME/.zig/latest/zig ]]; then ZIG=$HOME/.zig/latest/zig; fi
zig=$(type -P -- "${ZIG:-zig}") || fail 'install Zig 0.17.1 or set ZIG to its path'
zig=$(realpath -- "$zig")
cache=${ZIG_GLOBAL_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/zig}
zig_env=("${clean[@]}" ZIG_GLOBAL_CACHE_DIR="$cache" ZIG_LOCAL_CACHE_DIR="$work/zig-local")
cd "$archive"
[[ $("${zig_env[@]}" "$zig" version) == 0.17.1 ]] || fail 'Zig 0.17.1 is required'
"${zig_env[@]}" "$zig" build "${step[@]}" -Dtarget=aarch64-linux-gnu -Doptimize=ReleaseSafe --prefix "$prefix"

if [[ ${products[0]} == homed ]]; then
    # Share downloaded crates, not the caller's Cargo configuration or tokens.
    mkdir "$work/cargo" "$work/lib"
    registry=${CARGO_HOME:-$HOME/.cargo}/registry
    if [[ -d $registry ]]; then ln -s "$registry" "$work/cargo/registry"; fi
    install -m 0755 "$dir/zig-cc.sh" "$work/zig-cc"
    ln -s zig-cc "$work/zig-c++"
    target=aarch64-unknown-linux-musl
    rust_env=("${clean[@]}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CARGO_HOME="$work/cargo"
        ZIG="$zig" ZIG_GLOBAL_CACHE_DIR="$work/zig-musl" ZIG_LOCAL_CACHE_DIR="$work/zig-musl-local"
        CC_aarch64_unknown_linux_musl="$work/zig-cc" CXX_aarch64_unknown_linux_musl="$work/zig-c++")
    if [[ -n ${LIBCLANG_PATH:-} ]]; then rust_env+=(LIBCLANG_PATH="$LIBCLANG_PATH"); fi
    [[ $("${rust_env[@]}" rustc --version) == 'rustc 1.100.0 '* ]] || fail 'Rust 1.100.0 is required'

    # Bindgen must parse the same musl headers as AWS-LC, not the host libc.
    includes=$("${rust_env[@]}" "$work/zig-cc" -E -x c -v /dev/null 2>&1 | awk '
        /^#include <\.\.\.> search starts here:/ { capture=1; next }
        /^End of search list\./ { capture=0 }
        capture && sub(/^ +/, "") { printf " -isystem \"%s\"", $0 }')
    [[ -n $includes ]] || fail 'cannot determine Zig musl include paths'

    # home-http requests -lstdc++. Its AWS-LC C++ objects use Zig's libc++
    # ABI. Materialize those target archives in a private cache and supply a
    # linker group under the requested name. Rust owns the only CRT and libc.
    "${rust_env[@]}" "$work/zig-c++" -O3 -static -x c++ - -o "$work/cxx-link" <<<'int main() {}'
    shopt -s globstar nullglob
    runtime=("$work"/zig-musl/**/libc++.a "$work"/zig-musl/**/libc++abi.a)
    (( ${#runtime[@]} == 2 )) || fail 'cannot locate the Zig musl C++ runtime'
    printf 'GROUP ( %s %s )\n' "${runtime[@]}" > "$work/lib/libstdc++.a"

    "${rust_env[@]}" BINDGEN_EXTRA_CLANG_ARGS="--target=$target -nostdinc$includes" \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
        RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes -L native=$work/lib --remap-path-prefix=$work=/build" \
        cargo build --locked --release -p home-http --target "$target"
    install -m 0755 "target/$target/release/home-http" "$bin/home-http"
    # The static Rust executable needs no linker symbols at runtime. Mangled
    # names in .strtab can resemble tokens; scan the entire stripped payload.
    "${clean[@]}" llvm-strip --strip-all "$bin/home-http"
    "${clean[@]}" llvm-strip --strip-debug "$bin/homed" "$bin/omni-infer"
fi
if [[ ${products[-1]} == dnsd ]]; then
    "${clean[@]}" llvm-strip --strip-debug "$bin/dnsd"
fi

mkdir -p -- "$out"
for product in "${products[@]}"; do
    "${clean[@]}" APT_SOURCE_ROOT="$archive" bash "$dir/package.sh" "$product" "$version" "$bin" "$out"
done
