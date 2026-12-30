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
    source "$dir/build-http.sh"
    build_home_http "$work"
    "${clean[@]}" llvm-strip --strip-debug "$bin/homed" "$bin/omni-infer"
fi
if [[ ${products[-1]} == dnsd ]]; then
    "${clean[@]}" llvm-strip --strip-debug "$bin/dnsd"
fi

mkdir -p -- "$out"
for product in "${products[@]}"; do
    "${clean[@]}" APT_SOURCE_ROOT="$archive" bash "$dir/package.sh" "$product" "$version" "$bin" "$out"
done
