//! Compiles the verbatim upstream C sources. Every exported upstream symbol is renamed with
//! a `nextssl__simd__` prefix (via `-D` defines, no source edits) so no two upstreams can collide.
//!
//! `NEXTSSL_C_SANITIZE=1` compiles the C with `-fsanitize=address,undefined`. ASan needs a
//! sanitizer runtime at link time (build with `RUSTFLAGS=-Zsanitizer=address`, which supplies
//! it). UBSan runs in trap mode (`-fsanitize-trap=undefined`): any UB aborts the test with
//! SIGILL, and no second sanitizer runtime is linked (two runtimes collide).

const EXPORTED: &[&str] = &[
    "sph_simd224",
    "sph_simd224_addbits_and_close",
    "sph_simd224_close",
    "sph_simd224_init",
    "sph_simd256",
    "sph_simd256_addbits_and_close",
    "sph_simd256_close",
    "sph_simd256_init",
    "sph_simd384",
    "sph_simd384_addbits_and_close",
    "sph_simd384_close",
    "sph_simd384_init",
    "sph_simd512",
    "sph_simd512_addbits_and_close",
    "sph_simd512_close",
    "sph_simd512_init",
];

fn main() {
    let mut b = cc::Build::new();
    // Plain `char` is unsigned on Linux ARM but signed on x86, Windows, Apple and wasm, where the
    // upstreams were written and tested; make it signed everywhere (identical code on those targets).
    if !b.get_compiler().is_like_msvc() {
        b.flag("-fsigned-char");
    }
    b.file("upstream/simd.c")
        .file("shim.c")
        .include("upstream")
        .warnings(false);

    for sym in EXPORTED {
        b.define(sym, Some(format!("nextssl__simd__{sym}").as_str()));
    }

    // sph_types.h turns on unaligned sph_u32/sph_u64 loads and stores on x86 (SPH_DETECT_UNALIGNED): UBSan

    // "store to misaligned address" (CI run 48571485397). SPH_UNALIGNED=0 selects sphlib's own aligned-or-bytewise

    // path, which writes the same bytes (a build define, no source edit; upstream.patches does the same for the

    // crates that carry the patched-tree build).

    b.define("SPH_UNALIGNED", Some("0"));
    if std::env::var("NEXTSSL_C_SANITIZE").is_ok_and(|v| v == "1") {
        b.flag("-fsanitize=address,undefined")
            .flag("-fsanitize-trap=undefined")
            .flag("-fno-omit-frame-pointer")
            .flag("-g")
            .opt_level(1);
    }
    b.compile("nextssl_simd");
    println!("cargo:rerun-if-env-changed=NEXTSSL_C_SANITIZE");
    if std::path::Path::new("upstream").exists() {
        println!("cargo:rerun-if-changed=upstream");
    }
    if std::path::Path::new("shim.c").exists() {
        println!("cargo:rerun-if-changed=shim.c");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
