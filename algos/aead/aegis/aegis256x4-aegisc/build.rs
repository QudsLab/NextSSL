//! Compiles libaegis (verbatim C, MIT, Frank Denis; the copy bundled in the `aegis` crate 0.9.20) in two
//! passes: pass 1 finds every global symbol the C code defines, pass 2 force-includes a header that renames
//! each of them to `nextssl__aegis256x4_aegisc__<name>` (no two upstreams can collide). libaegis picks the
//! AES-NI/AVX2/AVX-512 (x86), NEON (aarch64), AltiVec (ppc) or portable code at run time (common/cpu.c); every
//! AEGIS variant is compiled because `aegis_init` selects all of them. `NEXTSSL_C_SANITIZE=1` adds ASan/UBSan(trap).
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

const SOURCES: &[&str] = &[
    "upstream/src/aegis128l/aegis128l.c",
    "upstream/src/aegis128l/aegis128l_aesni.c",
    "upstream/src/aegis128l/aegis128l_altivec.c",
    "upstream/src/aegis128l/aegis128l_neon_aes.c",
    "upstream/src/aegis128l/aegis128l_neon_sha3.c",
    "upstream/src/aegis128l/aegis128l_soft.c",
    "upstream/src/aegis128x2/aegis128x2.c",
    "upstream/src/aegis128x2/aegis128x2_aesni.c",
    "upstream/src/aegis128x2/aegis128x2_altivec.c",
    "upstream/src/aegis128x2/aegis128x2_avx2.c",
    "upstream/src/aegis128x2/aegis128x2_neon_aes.c",
    "upstream/src/aegis128x2/aegis128x2_soft.c",
    "upstream/src/aegis128x4/aegis128x4.c",
    "upstream/src/aegis128x4/aegis128x4_aesni.c",
    "upstream/src/aegis128x4/aegis128x4_altivec.c",
    "upstream/src/aegis128x4/aegis128x4_avx2.c",
    "upstream/src/aegis128x4/aegis128x4_avx512.c",
    "upstream/src/aegis128x4/aegis128x4_neon_aes.c",
    "upstream/src/aegis128x4/aegis128x4_soft.c",
    "upstream/src/aegis256/aegis256.c",
    "upstream/src/aegis256/aegis256_aesni.c",
    "upstream/src/aegis256/aegis256_altivec.c",
    "upstream/src/aegis256/aegis256_neon_aes.c",
    "upstream/src/aegis256/aegis256_soft.c",
    "upstream/src/aegis256x2/aegis256x2.c",
    "upstream/src/aegis256x2/aegis256x2_aesni.c",
    "upstream/src/aegis256x2/aegis256x2_altivec.c",
    "upstream/src/aegis256x2/aegis256x2_avx2.c",
    "upstream/src/aegis256x2/aegis256x2_neon_aes.c",
    "upstream/src/aegis256x2/aegis256x2_soft.c",
    "upstream/src/aegis256x4/aegis256x4.c",
    "upstream/src/aegis256x4/aegis256x4_aesni.c",
    "upstream/src/aegis256x4/aegis256x4_altivec.c",
    "upstream/src/aegis256x4/aegis256x4_avx2.c",
    "upstream/src/aegis256x4/aegis256x4_avx512.c",
    "upstream/src/aegis256x4/aegis256x4_avx512vl.c",
    "upstream/src/aegis256x4/aegis256x4_neon_aes.c",
    "upstream/src/aegis256x4/aegis256x4_soft.c",
    "upstream/src/common/common.c",
    "upstream/src/common/cpu.c",
    "upstream/src/common/softaes.c",
];
const INCLUDES: &[&str] = &["upstream/src/include"];
const PREFIX: &str = "nextssl__aegis256x4_aegisc__";

fn base() -> cc::Build {
    let mut b = cc::Build::new();
    // Plain `char` is unsigned on Linux ARM but signed on x86, Windows, Apple and wasm, where the
    // upstreams were written and tested; make it signed everywhere (identical code on those targets).
    if !b.get_compiler().is_like_msvc() {
        b.flag("-fsigned-char");
    }
    // libaegis enables AES-NI/AVX per function with `#pragma clang attribute` / GCC target pragmas, which
    // cl.exe ignores (it would emit illegal code paths); on MSVC targets it is compiled with clang-cl, as the
    // aegis crate does: same ABI and object format, linked by link.exe.
    if b.get_compiler().is_like_msvc() {
        b.compiler(clang_cl());
        // cl.exe merges C tentative definitions (common symbols); clang-cl defaults to -fno-common.
        b.flag("/clang:-fcommon");
    }
    // Pin the C dialect: GCC 15 defaults to C23, where `int f()` means no parameters; that breaks
    // K&R-era upstreams. gnu17 is the dialect these sources were written against.
    if !b.get_compiler().is_like_msvc() {
        b.flag("-std=gnu17");
    }
    b.warnings(false).opt_level(3);

    // Force-included preamble: scheme macros upstream's own build passes on the command line, plus (MSVC only) a no-op
    // `__attribute__` (GNU annotations carry no semantics for the portable C; cl.exe cannot take a function-like macro with /D).
    let mut pre = String::from("");
    let msvc = b.get_compiler().is_like_msvc();
    if msvc && !b.get_compiler().is_like_clang_cl() {
        pre.push_str("#define __attribute__(x)\n");
    }
    if !pre.is_empty() {
        let h = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("nextssl_pre.h");
        std::fs::write(&h, pre).unwrap();
        if msvc {
            b.flag(format!("/FI{}", h.display()));
        } else {
            b.flag("-include").flag(h.to_str().unwrap());
        }
    }
    for i in INCLUDES {
        b.include(i);
    }
    for s in SOURCES {
        b.file(s);
    }
    if std::env::var("NEXTSSL_C_SANITIZE").is_ok_and(|v| v == "1") {
        b.flag("-fsanitize=address,undefined")
            .flag("-fsanitize-trap=undefined")
            .flag("-fno-omit-frame-pointer")
            .flag("-g")
            .opt_level(1);
    }
    b
}

/// Names the compiler, sanitizers or linker define in an object; never renamed. Every other
/// global (including upstream names that start with `__`) gets the per-algorithm prefix.
fn toolchain_name(n: &str) -> bool {
    const P: &[&str] = &[
        "__asan",
        // ASan module globals (three underscores, e.g. ___asan_globals_registered).
        "___asan",
        "__odr_asan",
        "__ubsan",
        "__sancov",
        "__llvm",
        "__prof",
        "__covrec",
        "__gcov",
        "__imp_",
        "__start_",
        "__stop_",
        "__cxa",
        "__gxx",
        "__clang",
        "__emutls",
        "__tls",
        // MSVC auto-vectorizer flag (COMDAT, merged by the linker; emitted only at -O2).
        "__isa_available",
        // Windows ARM64 UCRT <fenv.h>: selectany constant, emitted where the CRT header is inlined at -O2.
        "_Fenv1",
    ];
    P.iter().any(|p| n.starts_with(p))
}

/// Inline functions of the Windows UCRT headers (stdio/time/wchar families). clang-cl emits them as
/// globals at -O0 on ARM64; they belong to the C runtime, so they are never renamed.
fn crt_inline(n: &str) -> bool {
    let b = n.trim_start_matches('_');
    // printf/scanf family only: [v][f|s|sn|w|c]printf or scanf, then any of _s, _l, _p.
    let mut s = b;
    while let Some(t) = s
        .strip_suffix("_l")
        .or_else(|| s.strip_suffix("_s"))
        .or_else(|| s.strip_suffix("_p"))
    {
        s = t;
    }
    let family = ["printf", "scanf"].iter().any(|f| {
        s.strip_suffix(f)
            .is_some_and(|p| p.len() <= 4 && p.bytes().all(|c| b"vfsnwc".contains(&c)))
    });
    family
        || matches!(
            b,
            "time"
                | "time32"
                | "time64"
                | "ctime"
                | "ctime_s"
                | "wctime"
                | "wctime_s"
                | "difftime"
                | "gmtime"
                | "gmtime_s"
                | "localtime"
                | "localtime_s"
                | "mktime"
                | "mkgmtime"
                | "timespec_get"
                | "fwide"
                | "mbsinit"
                | "wmemchr"
                | "wmemcmp"
                | "wmemset"
        )
}

fn defined_symbols(objs: &[PathBuf]) -> BTreeSet<String> {
    use object::{Architecture, BinaryFormat, Object, ObjectSymbol, SymbolKind};
    let mut out = BTreeSet::new();
    for o in objs {
        let data = std::fs::read(o).expect("read object");
        let f = object::File::parse(&*data).expect("parse object");
        let strip = f.format() == BinaryFormat::MachO
            || (f.format() == BinaryFormat::Coff && f.architecture() == Architecture::I386);
        for s in f.symbols() {
            if (s.is_undefined() && s.address() == 0) || !s.is_global() {
                continue;
            }
            if !matches!(
                s.kind(),
                SymbolKind::Text | SymbolKind::Data | SymbolKind::Tls | SymbolKind::Unknown
            ) {
                continue;
            }
            let Ok(mut n) = s.name() else { continue };
            if strip {
                n = n.strip_prefix('_').unwrap_or(n);
            }
            let ok = !n.is_empty()
                && !toolchain_name(n)
                && !n.starts_with("nextssl__")
                && n != "_fltused"
                && !crt_inline(n)
                && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                && !n.as_bytes()[0].is_ascii_digit();
            if ok {
                out.insert(n.to_string());
            }
        }
    }
    out
}

fn main() {
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let mut probe = base();
    probe.out_dir(out.join("probe"));
    std::fs::create_dir_all(out.join("probe")).unwrap();
    let objs = probe.compile_intermediates();
    let syms = defined_symbols(&objs);
    let hdr = out.join("nextssl_prefix.h");
    let mut f = std::fs::File::create(&hdr).unwrap();
    for s in &syms {
        writeln!(f, "#define {s} {PREFIX}{s}").unwrap();
    }
    drop(f);
    let mut b = base();
    if b.get_compiler().is_like_msvc() {
        b.flag(format!("/FI{}", hdr.display()));
    } else {
        b.flag("-include").flag(hdr.to_str().unwrap());
    }
    b.compile("nextssl_aegis256x4_aegisc");
    println!("cargo:rerun-if-env-changed=NEXTSSL_C_SANITIZE");
    println!("cargo:rerun-if-changed=upstream");
    if std::path::Path::new("shim.c").exists() {
        println!("cargo:rerun-if-changed=shim.c");
    }
    println!("cargo:rerun-if-changed=build.rs");
}

fn clang_cl() -> PathBuf {
    nextssl_cbuild::directive!("cargo:rerun-if-env-changed=NEXTSSL_CLANG_CL");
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
    panic!(
        "this algorithm's C upstream needs clang-cl on MSVC targets (libaegis target pragmas): \
         install LLVM or set NEXTSSL_CLANG_CL to clang-cl.exe"
    );
}
