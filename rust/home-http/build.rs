fn main() {
    // AWS-LC's static SSL library links C++ components on Linux targets.
    println!("cargo:rustc-link-lib=stdc++");
    println!("cargo:rerun-if-changed=build.rs");
}
