//! Generated wiring. Compiles the verbatim PQClean sources in two passes: pass 1 finds every
//! global symbol the C code defines, pass 2 force-includes a header that renames each of them to
//! `nextssl__ncc_sign__<name>` (no two upstreams can collide). `NEXTSSL_C_SANITIZE=1` adds ASan/UBSan(trap).
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

const SOURCES: &[&str] = &[
    "upstream/cryptoint/int32_optblocker.c",
    "upstream/cryptoint/int64_optblocker.c",
    "upstream/cryptoint/uint32_optblocker.c",
    "upstream/cryptoint/uint8_optblocker.c",
    "upstream/nccsign1/aes.c",
    "upstream/nccsign1/fips202.c",
    "upstream/nccsign1/packing.c",
    "upstream/nccsign1/poly.c",
    "upstream/nccsign1/reduce.c",
    "upstream/nccsign1/rounding.c",
    "upstream/nccsign1/sign.c",
    "upstream/nccsign1/symmetric-aes.c",
    "upstream/nccsign1/symmetric-shake.c",
    "shim.c",
];
const INCLUDES: &[&str] = &["upstream/nccsign1", "upstream/cryptoint", "compat"];
const PREFIX: &str = "nextssl__ncc_sign__";

fn base() -> cc::Build {
    let mut b = cc::Build::new();
    // Plain `char` is unsigned on Linux ARM but signed on x86, Windows, Apple and wasm, where the
    // upstreams were written and tested; make it signed everywhere (identical code on those targets).
    if !b.get_compiler().is_like_msvc() {
        b.flag("-fsigned-char");
    }
    // Pin the C dialect: GCC 15 defaults to C23, where `int f()` means no parameters; that breaks
    // K&R-era upstreams. gnu17 is the dialect these sources were written against.
    if !b.get_compiler().is_like_msvc() {
        b.flag("-std=gnu17");
    }
    b.warnings(false).opt_level(2);

    // Force-included preamble: scheme macros upstream's own build passes on the command line, plus (MSVC only) a no-op
    // `__attribute__` (GNU annotations carry no semantics for the portable C; cl.exe cannot take a function-like macro with /D).
    let mut pre = String::from("");
    let msvc = b.get_compiler().is_like_msvc();
    if msvc {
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
    // Off x86 (wasm32, aarch64): sign.h declares unused extern AVX constants; only the type name is needed.
    if !matches!(
        std::env::var("CARGO_CFG_TARGET_ARCH").as_deref(),
        Ok("x86_64") | Ok("x86")
    ) {
        b.include("compat-wasm");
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
        if f.format() == BinaryFormat::Wasm {
            // object 0.36 reports no global symbol of a wasm relocatable object (0.37 does, but moving
            // this crate to it changes Cargo.lock and with it every result key); the wasm toolchain's
            // llvm-nm lists them.
            let nm = std::process::Command::new("llvm-nm")
                .args(["--defined-only", "--extern-only", "--format=just-symbols"])
                .arg(o)
                .output()
                .expect("llvm-nm (needed to read wasm objects)");
            assert!(nm.status.success(), "llvm-nm failed on {}", o.display());
            for n in String::from_utf8_lossy(&nm.stdout).lines() {
                let n = n.trim();
                // Itanium-mangled C++ free function `_Z<len><name>...`: rename the plain identifier, as for
                // ELF and Mach-O below. Without it the C++ names stayed unprefixed on wasm and another crate's
                // same-named function was linked into the all-algorithm test binary (paeq's
                // `crypto_aead_encrypt`, CI run 48864137168).
                if let Some(r) = n
                    .strip_prefix("_Z")
                    .filter(|r| r.as_bytes().first().is_some_and(|c| c.is_ascii_digit()))
                {
                    let digits: String = r.chars().take_while(|c| c.is_ascii_digit()).collect();
                    let len: usize = digits.parse().unwrap_or(0);
                    let rest = &r[digits.len()..];
                    if len > 0 && rest.len() >= len {
                        let id = &rest[..len];
                        if !toolchain_name(id)
                            && !id.as_bytes()[0].is_ascii_digit()
                            && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                        {
                            out.insert(id.to_string());
                        }
                    }
                    continue;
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
            continue;
        }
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
    b.compile("nextssl_ncc_sign");
    println!("cargo:rerun-if-env-changed=NEXTSSL_C_SANITIZE");
    if std::path::Path::new("upstream").exists() {
        println!("cargo:rerun-if-changed=upstream");
        println!("cargo:rerun-if-changed=compat");
    }
    if std::path::Path::new("shim.c").exists() {
        println!("cargo:rerun-if-changed=shim.c");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
