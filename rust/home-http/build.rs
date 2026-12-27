fn main() {
    // AWS-LC's static SSL library links C++ components on Linux targets.
    println!("cargo:rustc-link-lib=stdc++");
    // Transport integration tests compile the private DTLS module directly,
    // so they don't inherit the library target's native link directives.
    println!("cargo:rustc-link-arg-tests=-lstdc++");
    println!("cargo:rerun-if-changed=build.rs");
}
