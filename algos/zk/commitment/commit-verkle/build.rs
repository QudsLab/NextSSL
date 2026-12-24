//! Nothing to compile: the Rust files in `upstream/` are modules of `glue.rs`.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
