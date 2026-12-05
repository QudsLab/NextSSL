//! Builds NTL (upstream/, verbatim) as the static library `nextssl_ntl`. MSVC targets use clang-cl.
use std::path::PathBuf;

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
    panic!("nextssl-ntl needs clang-cl on MSVC targets: install LLVM or set NEXTSSL_CLANG_CL to clang-cl.exe");
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let rel = |p: &str| manifest.join(p);

    let mut b = cc::Build::new();
    b.cpp(true);
    if b.get_compiler().is_like_msvc() {
        b.compiler(clang_cl());
        b.flag("/EHsc");
    }
    b.warnings(false).opt_level(2);
    b.include(rel("compat"))
        .include(rel("upstream").join("include"))
        .include(rel("upstream").join("src"));
    let mut srcs: Vec<PathBuf> = std::fs::read_dir(rel("upstream").join("src"))
        .expect("read upstream/src")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "cpp"))
        .collect();
    srcs.sort();
    for s in srcs {
        b.file(s);
    }
    // GetTime.cpp and GetPID.cpp are written by the package's setup scripts, which pick one of GetTime0-5 / GetPID1-2 for the
    // platform: getrusage and getpid on Unix; clock() (wall time, what NTL itself uses on Windows) and 0 elsewhere.
    let unix =
        std::env::var("CARGO_CFG_TARGET_FAMILY").is_ok_and(|f| f.split(',').any(|x| x == "unix"));
    let (gt, gp) = if unix {
        ("GetTime1.cpp", "GetPID1.cpp")
    } else {
        ("GetTime4.cpp", "GetPID2.cpp")
    };
    b.file(rel("upstream").join("src_platform").join(gt));
    b.file(rel("upstream").join("src_platform").join(gp));
    // The prefix renames (compat/NTL/nextssl_ntl_rename.h) reach most files through NTL/config.h, but the GetTime/GetPID
    // files include no NTL header: force the rename header in front of every file.
    let rename = rel("compat").join("NTL").join("nextssl_ntl_rename.h");
    if b.get_compiler().is_like_msvc() {
        b.flag(format!("/FI{}", rename.display()));
    } else {
        b.flag("-include").flag(rename.to_str().unwrap());
    }
    // wasm32: no file streams (see compat/ns_nofs.h); the header goes in front of every NTL file
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32") {
        b.flag("-include")
            .flag(rel("compat").join("ns_nofs.h").to_str().unwrap());
    }
    b.compile("nextssl_ntl");

    println!(
        "cargo:include={}",
        rel("upstream").join("include").display()
    );
    println!("cargo:compat={}", rel("compat").display());
    for p in ["upstream", "compat", "build.rs"] {
        println!("cargo:rerun-if-changed={p}");
    }
}
