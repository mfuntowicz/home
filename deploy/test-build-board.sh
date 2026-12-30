#!/bin/bash
# Offline: produce tiny ELF fixtures, never compile or execute a service.
set -euo pipefail
export LC_ALL=C
tmp=$(mktemp -d /tmp/home-build-test.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
fail() { echo "test-build-board: $*" >&2; exit 1; }
mkdir -p "$tmp/src/deploy/apt" "$tmp/tools" "$tmp/home" "$tmp/committed" "$tmp/empty"
cp deploy/apt/*.sh "$tmp/src/deploy/apt/"
cp deploy/build-board.sh "$tmp/src/deploy/"
cd "$tmp/src"
export PATH="$tmp/tools:$PATH" ZIG="$tmp/tools/zig" HOME="$tmp/home" BUILD_TEST_PRIVATE=1
unset CARGO_HOME RUSTUP_HOME ZIG_GLOBAL_CACHE_DIR ZIG_LOCAL_CACHE_DIR
printf '.text\n.global _start\n_start: nop\n' > "$tmp/start.S"
for arch in aarch64 x86_64; do
    clang --target="$arch-linux-musl" -fuse-ld=lld -nostdlib -static -g "$tmp/start.S" -o "$tmp/$arch"
done

# Compiler doubles take their inputs from the build's current source tree.
cat > "$ZIG" <<'DOUBLE'
#!/bin/bash
set -eu
[[ ! -v BUILD_TEST_PRIVATE ]]
case $1 in
    version) echo 0.17.1 ;;
    build)
        case $2 in
            install-homed) programs=(homed) ;;
            install-omni-worker) programs=(omni-infer) ;;
            dnsd) programs=(dnsd) ;;
            -D*) programs=(homed omni-infer dnsd) ;;
            *) exit 1 ;;
        esac
        [[ " $* " == *' -Dtarget=aarch64-linux-gnu '* && " $* " == *' -Doptimize=ReleaseSafe '* ]]
        [[ -v SOURCE_DATE_EPOCH || " $* " == *' -Dcpu=cortex_a55 '* ]]
        while [[ $1 != --prefix ]]; do shift; done
        mkdir -p "$2/bin"
        for program in "${programs[@]}"; do cp zig-input "$2/bin/$program"; done ;;
    cc) printf '#include <...> search starts here:\n /musl/include\nEnd of search list.\n' ;;
    c++) mkdir -p "$ZIG_GLOBAL_CACHE_DIR/o"; touch "$ZIG_GLOBAL_CACHE_DIR/o/"{libc++,libc++abi}.a ;;
    *) exit 1 ;;
esac
DOUBLE
cat > "$tmp/tools/cargo" <<'DOUBLE'
#!/bin/bash
set -eu
[[ ! -v BUILD_TEST_PRIVATE && $BINDGEN_EXTRA_CLANG_ARGS == *'/musl/include'* ]]
[[ " $* " == *' --locked '* && " $* " == *' --release '* && " $* " == *' -p home-http '* ]]
while [[ $1 != --target ]]; do shift; done
[[ $2 == aarch64-unknown-linux-musl ]]
install -D -m 0755 rust-input "${CARGO_TARGET_DIR:-target}/$2/release/home-http"
DOUBLE
printf '#!/bin/bash\necho "rustc 1.100.0 (fixture)"\n' > "$tmp/tools/rustc"

# Protect APT's archived source and isolated compiler environment during extraction.
cat > "$tmp/tools/git" <<'DOUBLE'
#!/bin/bash
set -eu
case $1 in
    rev-parse) echo test-commit ;;
    show) echo 1234567890 ;;
    archive) tar -c -C ../committed . ;;
    *) exit 1 ;;
esac
DOUBLE
chmod +x "$tmp/tools/"*
printf 'echo 1.0.0\n' > deploy/apt/version.sh
cat > deploy/apt/package.sh <<'DOUBLE'
set -eu
[[ $SOURCE_DATE_EPOCH == 1234567890 && ! -v BUILD_TEST_PRIVATE ]]
cp "$3/"{homed,home-http,omni-infer} "$4/"
DOUBLE
for input in zig-input rust-input; do
    cp "$tmp/aarch64" "$tmp/committed/$input"
    cp "$tmp/x86_64" "$input"
done
bash deploy/apt/build.sh beta "$tmp/apt" homed
for program in homed home-http omni-infer; do
    readelf -h "$tmp/apt/$program" | grep -q AArch64 || fail "APT used checkout $program"
done
echo 'APT archive fixture passed'

build() { bash deploy/build-board.sh "$@"; }
reject_build() {
    if build "$@" > "$tmp/log" 2>&1; then fail "accepted $*"; fi
}
cp "$tmp/aarch64" zig-input
cp "$tmp/aarch64" rust-input
for component in board homed home-http dnsd; do
    out="$tmp/out $component"
    mkdir "$out"
    build "$component" "$out"
    expected=("$component")
    if [[ $component == board ]]; then expected=(homed home-http); fi
    for program in "${expected[@]}"; do
        [[ -x $out/$program && ! -L $out/$program ]] || fail "missing $program"
        sections=$(readelf -WS "$out/$program")
        [[ $sections != *'.debug_info'* ]] || fail "unstripped $program"
        if [[ $program == home-http && $sections == *'.symtab'* ]]; then fail 'unstripped Rust symbols'; fi
        rm "$out/$program"
    done
    rmdir "$out" || fail "unexpected $component output"
done
for component in board homed; do
    out="$tmp/with assistant $component"
    mkdir "$out"
    build --with-assistant "$component" "$out"
    [[ -x $out/homed && -x $out/omni-infer ]] || fail 'CLI and worker must ship together'
    [[ $(readelf -WS "$out/omni-infer") != *'.debug_info'* ]] || fail 'unstripped worker'
done
reject_build --with-assistant dnsd "$tmp/empty"
reject_build --with-assistant home-http "$tmp/empty"
reject_build board
reject_build board "$tmp/empty" extra
reject_build bogus "$tmp/empty"
reject_build homed ../empty
reject_build homed "$tmp/missing"
touch "$tmp/empty/.keep"
reject_build dnsd "$tmp/empty"
rm "$tmp/empty/.keep"
cp "$tmp/x86_64" rust-input
reject_build board "$tmp/empty"
cp "$tmp/x86_64" zig-input
reject_build dnsd "$tmp/empty"
rmdir "$tmp/empty" || fail 'partial output after rejection'
echo 'Board build fixtures passed'
