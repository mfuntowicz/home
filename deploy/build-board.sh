#!/bin/bash
# Build the active checkout for VENTUNO Q; do not install or upload anything.
set -euo pipefail

fail() { echo "build-board: $*" >&2; exit 1; }
usage() { fail 'usage: bash deploy/build-board.sh [--with-assistant] board|homed|home-http|dnsd OUT_DIR'; }
assistant=false
if [[ ${1:-} == --with-assistant ]]; then
    assistant=true
    shift
fi
(( $# == 2 )) || usage
case $1 in
    board) programs=(homed home-http) ;;
    homed|home-http|dnsd) programs=("$1") ;;
    *) usage ;;
esac
if [[ $assistant == true ]]; then
    [[ $1 == board || $1 == homed ]] || usage
    programs+=(omni-infer)
fi
out=$2
[[ $out == /* && -d $out && ! -L $out ]] || fail 'OUT_DIR must be an existing absolute directory'
shopt -s dotglob nullglob
contents=("$out"/*)
(( ${#contents[@]} == 0 )) || fail 'OUT_DIR must be empty'
shopt -u dotglob nullglob

work=$(mktemp -d /tmp/home-board-build.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
bin=$work/install/bin
mkdir -p "$work/home" "$bin"
clean=(env -i PATH="$PATH" HOME="$work/home" TMPDIR="$work" LC_ALL=C TZ=UTC)
zig=$(type -P -- "${ZIG:-$HOME/.zig/latest/zig}") || fail 'install Zig 0.17.1 or set ZIG to its path'
zig=$(realpath -- "$zig")
cache=${ZIG_GLOBAL_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/zig}
zig_env=("${clean[@]}" ZIG_GLOBAL_CACHE_DIR="$cache" ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$PWD/.zig-cache}")
[[ $("${zig_env[@]}" "$zig" version) == 0.17.1 ]] || fail 'Zig 0.17.1 is required'

files=()
for program in "${programs[@]}"; do
    file=$bin/$program
    if [[ $program == home-http ]]; then
        dir=$PWD/deploy/apt
        source "$dir/build-http.sh"
        # Stable compiler paths keep Cargo fingerprints valid. RUSTFLAGS splits
        # at whitespace, so use the isolated APT layout for such checkouts.
        tools=$work
        if [[ $PWD != *[[:space:]]* ]]; then
            tools=$PWD/target/board-http
            mkdir -p "$tools"
            exec 9<"$tools"
            flock 9
        fi
        build_home_http "$tools"
    else
        step=$program
        if [[ $program == homed ]]; then step=install-homed; fi
        if [[ $program == omni-infer ]]; then step=install-omni-worker; fi
        "${zig_env[@]}" "$zig" build "$step" -Dtarget=aarch64-linux-gnu -Dcpu=cortex_a55 \
            -Doptimize=ReleaseSafe --prefix "$work/install"
        "${clean[@]}" llvm-strip --strip-debug "$file"
    fi
    "${clean[@]}" readelf --wide --file-header "$file" | awk '
        $1 == "Class:" && $2 == "ELF64" {bits = 1}
        $1 == "Data:" && /little endian$/ {le = 1}
        $1 == "Machine:" && $2 == "AArch64" {arm = 1}
        $1 == "Type:" && ($2 == "EXEC" || $2 == "DYN") {exec_type = 1}
        /^  Entry point address:/ && $4 ~ /^0x0*[1-9a-f]/ {entry = 1}
        END {exit !(bits && le && arm && exec_type && entry)}' || fail "$program is not an arm64 executable"
    files+=("$file")
done
install -m 0755 -t "$out" "${files[@]}"
