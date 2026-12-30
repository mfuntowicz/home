# Sourced by the APT and checkout builds from their respective source roots.
# Callers supply clean[] (env -i), zig, dir (APT scripts), work (fresh private
# staging), bin and fail(). $1 is a private or exclusively locked toolchain dir.
build_home_http() (
    tools=$1
    # Share downloaded crates, not the caller's Cargo configuration or tokens.
    mkdir "$work/cargo"
    mkdir -p "$tools/lib"
    registry=${CARGO_HOME:-$HOME/.cargo}/registry
    if [[ -d $registry ]]; then ln -s "$registry" "$work/cargo/registry"; fi
    install -C -m 0755 "$dir/zig-cc.sh" "$tools/zig-cc"
    ln -sf zig-cc "$tools/zig-c++"
    target=aarch64-unknown-linux-musl
    rust_env=("${clean[@]}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CARGO_HOME="$work/cargo"
        ZIG="$zig" ZIG_GLOBAL_CACHE_DIR="$tools/zig-musl" ZIG_LOCAL_CACHE_DIR="$tools/zig-musl-local"
        CC_aarch64_unknown_linux_musl="$tools/zig-cc" CXX_aarch64_unknown_linux_musl="$tools/zig-c++")
    if [[ -n ${LIBCLANG_PATH:-} ]]; then rust_env+=(LIBCLANG_PATH="$LIBCLANG_PATH"); fi
    [[ $("${rust_env[@]}" rustc --version) == 'rustc 1.100.0 '* ]] || fail 'Rust 1.100.0 is required'

    # Bindgen must parse the same musl headers as AWS-LC, not the host libc.
    includes=$("${rust_env[@]}" "$tools/zig-cc" -E -x c -v /dev/null 2>&1 | awk '
        /^#include <\.\.\.> search starts here:/ { capture=1; next }
        /^End of search list\./ { capture=0 }
        capture && sub(/^ +/, "") { printf " -isystem \"%s\"", $0 }')
    [[ -n $includes ]] || fail 'cannot determine Zig musl include paths'

    # home-http requests -lstdc++. Its AWS-LC C++ objects use Zig's libc++
    # ABI. Materialize those target archives in a private cache and supply a
    # linker group under the requested name. Rust owns the only CRT and libc.
    "${rust_env[@]}" "$tools/zig-c++" -O3 -static -x c++ - -o "$work/cxx-link" <<<'int main() {}'
    shopt -s globstar nullglob
    runtime=("$tools"/zig-musl/**/libc++.a "$tools"/zig-musl/**/libc++abi.a)
    (( ${#runtime[@]} == 2 )) || fail 'cannot locate the Zig musl C++ runtime'
    printf 'GROUP ( %s %s )\n' "${runtime[@]}" > "$tools/lib/libstdc++.a"

    "${rust_env[@]}" BINDGEN_EXTRA_CLANG_ARGS="--target=$target -nostdinc$includes" \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
        RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes -L native=$tools/lib --remap-path-prefix=$tools=/build" \
        cargo build --locked --release -p home-http --target "$target"
    install -m 0755 "target/$target/release/home-http" "$bin/home-http"
    # The static Rust executable needs no linker symbols at runtime. Mangled
    # names in .strtab can resemble tokens; scan the entire stripped payload.
    "${clean[@]}" llvm-strip --strip-all "$bin/home-http"
)
