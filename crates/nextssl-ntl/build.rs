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
        let h =
            std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("nextssl_wasi_cxx.h");
        // wasi libc++ has no exception support: a throw aborts loudly (as for the other C++ upstreams).
        std::fs::write(&h, "/* NextSSL compat (not upstream), force-included only for C++ upstreams on wasm32.\n * 1. The wasi libc++ is built with _LIBCPP_HAS_NO_THREADS, so <mutex> declares no std::mutex, while\n *    upstreams such as Crypto++ guard lazy singletons with one. A wasm32 module without the threads\n *    proposal runs on one thread, so a lock that does nothing is exact.\n * 2. The wasi libc++abi has no exception support (__cxa_throw is missing). The glue validates every\n *    length and parameter before calling the upstream, so a throw is not expected; if one happens the\n *    module stops loudly (abort) instead of continuing. Weak, so the C++ libraries can link together. */\n#ifndef NEXTSSL_WASI_CXX_H\n#define NEXTSSL_WASI_CXX_H\n#include <cstddef>\n#include <cstdio>\n#include <cstdlib>\n#include <mutex>\n#include <typeinfo>\n#if defined(_LIBCPP_HAS_NO_THREADS)\nnamespace std {\nclass mutex {\npublic:\n    constexpr mutex() noexcept = default;\n    mutex(const mutex &) = delete;\n    mutex &operator=(const mutex &) = delete;\n    void lock() noexcept {}\n    bool try_lock() noexcept { return true; }\n    void unlock() noexcept {}\n};\n} // namespace std\n#endif\nextern \"C\" {\n__attribute__((weak)) void *__cxa_allocate_exception(std::size_t n) noexcept {\n    void *p = std::malloc(n);\n    if (!p) std::abort();\n    return p;\n}\n__attribute__((weak, noreturn)) void __cxa_throw(void *, std::type_info *, void (*)(void *)) {\n    std::fputs(\"nextssl: C++ exception thrown in a wasm32 build (no exception support), aborting\\n\", stderr);\n    std::abort();\n}\n}\n#endif\n").expect("write nextssl_wasi_cxx.h");
        b.flag("-include").flag(h.to_str().unwrap());
        // GetTime4.cpp calls clock(): wasi-libc has it only in its process-clocks emulation library.
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("wasi") {
            b.define("_WASI_EMULATED_PROCESS_CLOCKS", None);
            println!("cargo:rustc-link-lib=wasi-emulated-process-clocks");
        }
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
