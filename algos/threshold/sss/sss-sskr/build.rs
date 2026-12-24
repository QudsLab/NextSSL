//! Nothing to compile: `glue.rs` is Rust code; `upstream/` holds the reference.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
