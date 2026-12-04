//! Builds libtommath (upstream/, verbatim) + glue/ as the static library `nextssl_bignum`.
//! `glue/nextssl_ltm_rename.h` (generated) is force-included in every unit and prefixes libtommath's external
//! names with `nextssl_ltm_`. MSVC targets use clang-cl (NEXTSSL_CLANG_CL) like every other C crate.
use std::path::PathBuf;

const GLUE_C: &[&str] = &["glue/ns_gmp.c", "glue/ns_bn.c", "glue/ns_rand.c"];

fn clang_cl() -> PathBuf {
    println!("cargo:rerun-if-env-changed=NEXTSSL_CLANG_CL");
    if let Some(p) = std::env::var_os("NEXTSSL_CLANG_CL") {
        return PathBuf::from(p);
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.push(PathBuf::from(r"C:\Program Files\LLVM\bin"));
    for d in dirs {
        let c = d.join("clang-cl.exe");
        if c.is_file() {
            return c;
        }
    }
    panic!("nextssl-bignum needs clang-cl on MSVC targets: install LLVM or set NEXTSSL_CLANG_CL to clang-cl.exe");
}

fn main() {
    // LibTomMath's platform RNG (never reached: the glue passes caller entropy) references CryptGenRandom.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-lib=advapi32");
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let rel = |p: &str| manifest.join(p);
    let wasm = std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a| a == "wasm32");

    let mut b = cc::Build::new();
    if b.get_compiler().is_like_msvc() {
        b.compiler(clang_cl());
    }
    let msvc = b.get_compiler().is_like_msvc();
    let rename = rel("glue/nextssl_ltm_rename.h");
    if msvc {
        b.flag("/clang:-fno-strict-aliasing")
            .flag("/FI")
            .flag(rename.to_str().unwrap());
    } else {
        b.flag("-std=gnu17")
            .flag("-fno-strict-aliasing")
            .flag("-include")
            .flag(rename.to_str().unwrap());
    }
    b.warnings(false).opt_level(2);
    b.define("MP_NO_FILE", None); // no stdio file I/O in libtommath
    if wasm {
        b.define("MP_NO_DEV_URANDOM", None); // no entropy source on wasm: callers install one (nextssl_bignum_rand_set)
    }
    b.include(rel("upstream"))
        .include(rel("include"))
        .include(rel("glue"));

    let mut srcs: Vec<PathBuf> = std::fs::read_dir(rel("upstream"))
        .expect("read upstream/")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy().into_owned();
            n.starts_with("bn_") && n.ends_with(".c") && n != "bn_deprecated.c"
        })
        .collect();
    srcs.sort();
    for s in srcs {
        b.file(s);
    }
    for f in GLUE_C {
        b.file(rel(f));
    }
    b.compile("nextssl_bignum");

    println!("cargo:include={}", rel("include").display());
    for p in ["upstream", "glue", "include", "build.rs"] {
        println!("cargo:rerun-if-changed={p}");
    }
}
