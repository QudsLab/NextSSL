//! Nothing to compile: `glue.rs` is a Rust port of the file in `upstream/`.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
