//! Generated wiring. Compiles the verbatim upstream sources in two passes: pass 1 finds every
//! global symbol the code defines (C++ free functions by their plain name), pass 2 force-includes a
//! header that renames each of them to `nextssl__libecc_ecosdsa_gost2001_cryptopro_a_streebog256__<name>` (no two upstreams can collide).
//! C and C++ sources are built separately (cc `.cpp(true)` only for the C++ set).
//! `NEXTSSL_C_SANITIZE=1` adds ASan/UBSan(trap).
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

const SOURCES: &[&str] = &[
    "upstream/src/curves/aff_pt.c",
    "upstream/src/curves/aff_pt_edwards.c",
    "upstream/src/curves/aff_pt_montgomery.c",
    "upstream/src/curves/curves.c",
    "upstream/src/curves/ec_edwards.c",
    "upstream/src/curves/ec_montgomery.c",
    "upstream/src/curves/ec_params.c",
    "upstream/src/curves/ec_shortw.c",
    "upstream/src/curves/prj_pt.c",
    "upstream/src/fp/fp.c",
    "upstream/src/fp/fp_add.c",
    "upstream/src/fp/fp_montgomery.c",
    "upstream/src/fp/fp_mul.c",
    "upstream/src/fp/fp_mul_redc1.c",
    "upstream/src/fp/fp_pow.c",
    "upstream/src/fp/fp_rand.c",
    "upstream/src/fp/fp_sqrt.c",
    "upstream/src/hash/hash_algs.c",
    "upstream/src/hash/streebog.c",
    "upstream/src/nn/nn.c",
    "upstream/src/nn/nn_add.c",
    "upstream/src/nn/nn_div.c",
    "upstream/src/nn/nn_logical.c",
    "upstream/src/nn/nn_mod_pow.c",
    "upstream/src/nn/nn_modinv.c",
    "upstream/src/nn/nn_mul.c",
    "upstream/src/nn/nn_mul_redc1.c",
    "upstream/src/nn/nn_rand.c",
    "upstream/src/sig/ec_key.c",
    "upstream/src/sig/ecosdsa.c",
    "upstream/src/sig/ecsdsa.c",
    "upstream/src/sig/ecsdsa_common.c",
    "upstream/src/sig/sig_algs.c",
    "upstream/src/utils/utils.c",
    "shim.c",
];
const CPP_SOURCES: &[&str] = &[];
const INCLUDES: &[&str] = &["upstream/src", "compat"];
const DEFINES: &[(&str, &str)] = &[
    ("WITH_STDLIB", ""),
    ("WITH_LIBECC_CONFIG_OVERRIDE", ""),
    ("WITH_CURVE_GOST_R3410_2001_CRYPTOPRO_A_PARAMSET", ""),
    ("WITH_HASH_STREEBOG256", ""),
    ("WITH_SIG_ECOSDSA", ""),
    ("WITH_SIG_ECSDSA", ""),
    ("WITH_HASH_STREEBOG512", ""),
    ("NS_SIG", "ECOSDSA"),
    ("NS_CURVE", "GOST_R3410_2001_CRYPTOPRO_A_PARAMSET"),
    ("NS_HASH", "STREEBOG256"),
];
const PREFIX: &str = "nextssl__libecc_ecosdsa_gost2001_cryptopro_a_streebog256__";

fn base(cpp: bool) -> cc::Build {
    let mut b = cc::Build::new();
    // Plain `char` is unsigned on Linux ARM but signed on x86, Windows, Apple and wasm, where the
    // upstreams were written and tested; make it signed everywhere (identical code on those targets).
    if !b.get_compiler().is_like_msvc() {
        b.flag("-fsigned-char");
    }
    // libecc words.h: WORDSIZE for wasm32 (it picks 64 for every platform it knows, do the same).
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32") {
        b.define("WORDSIZE", Some("64"));
    }
    // Pin the C dialect: GCC 15 defaults to C23, where `int f()` means no parameters; that breaks
    // K&R-era upstreams. gnu17 is the dialect these sources were written against.
    if !cpp && !b.get_compiler().is_like_msvc() {
        b.flag("-std=gnu17");
    }
    b.warnings(false).opt_level(2);
    if cpp {
        b.cpp(true);
    }
    for i in INCLUDES {
        b.include(i);
    }
    for (k, v) in DEFINES {
        b.define(k, if v.is_empty() { None } else { Some(*v) });
    }
    if b.get_compiler().is_like_msvc() {
        b.flag("/FIns_pre.h");
    } else {
        b.flag("-include").flag("ns_pre.h");
    }
    for s in if cpp { CPP_SOURCES } else { SOURCES } {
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
            // MSVC-mangled free function or global `?name@@...`: the same plain identifier (without this, the
            // C++ names stayed unprefixed on Windows and another crate's same-named function was linked into
            // the all-algorithm binaries: paeq's `Init`/`mul`, 2026-12-09).
            if let Some(r) = n.strip_prefix('?') {
                let id = r.split('@').next().unwrap_or("");
                if !id.is_empty()
                    && r[id.len()..].starts_with("@@")
                    && !toolchain_name(id)
                    && !id.starts_with("nextssl__")
                    && !id.as_bytes()[0].is_ascii_digit()
                    && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    out.insert(id.to_string());
                }
                continue;
            }
            // Itanium-mangled free function `_Z<len><name>...`: rename the plain identifier.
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
    }
    out
}

fn main() {
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let sets = [
        (
            false,
            SOURCES.is_empty(),
            "probe",
            "nextssl_libecc_ecosdsa_gost2001_cryptopro_a_streebog256",
        ),
        (
            true,
            CPP_SOURCES.is_empty(),
            "probe_cpp",
            "nextssl_libecc_ecosdsa_gost2001_cryptopro_a_streebog256_cpp",
        ),
    ];
    let mut objs = Vec::new();
    for (cpp, empty, dir, _) in sets {
        if empty {
            continue;
        }
        let mut probe = base(cpp);
        probe.out_dir(out.join(dir));
        std::fs::create_dir_all(out.join(dir)).unwrap();
        objs.extend(probe.compile_intermediates());
    }
    let syms = defined_symbols(&objs);
    let hdr = out.join("nextssl_prefix.h");
    let mut f = std::fs::File::create(&hdr).unwrap();
    for s in &syms {
        writeln!(f, "#define {s} {PREFIX}{s}").unwrap();
    }
    drop(f);
    for (cpp, empty, _, lib) in sets {
        if empty {
            continue;
        }
        let mut b = base(cpp);
        if b.get_compiler().is_like_msvc() {
            b.flag(format!("/FI{}", hdr.display()));
        } else {
            b.flag("-include").flag(hdr.to_str().unwrap());
        }
        link_shared(&mut b, lib, cpp);
    }
    println!("cargo:rerun-if-env-changed=NEXTSSL_C_SANITIZE");
    if std::path::Path::new("upstream").exists() {
        println!("cargo:rerun-if-changed=upstream");
        println!("cargo:rerun-if-changed=compat");
    }
    if std::path::Path::new("shim.c").exists() {
        println!("cargo:rerun-if-changed=shim.c");
    }
    if std::path::Path::new("shim.cpp").exists() {
        println!("cargo:rerun-if-changed=shim.cpp");
    }
    println!("cargo:rerun-if-changed=build.rs");
}

// BEGIN SHARED LINK (cargo xtask build-link)
// Compiles `b`, then publishes the static library into one directory shared by every C-backed
// algorithm (see xtask/src/buildlink.rs). The library is renamed `<lib>_<hash>` so names stay unique.
fn link_shared(b: &mut cc::Build, lib: &str, cpp: bool) {
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    b.cargo_metadata(false).compile(lib);
    let msvc = b.get_compiler().is_like_msvc();
    let pkg_dir = out.parent().expect("OUT_DIR has a parent");
    let tag = pkg_dir
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.rsplit('-').next())
        .unwrap_or("0");
    let shared = pkg_dir.parent().expect("build dir").join("nextssl-c-libs");
    std::fs::create_dir_all(&shared).expect("create shared lib dir");
    let uniq = format!("{lib}_{tag}");
    let file = |n: &str| {
        if msvc {
            format!("{n}.lib")
        } else {
            format!("lib{n}.a")
        }
    };
    let tmp = shared.join(format!("{}.tmp", file(&uniq)));
    std::fs::copy(out.join(file(lib)), &tmp).expect("copy static library");
    std::fs::rename(&tmp, shared.join(file(&uniq))).expect("publish static library");
    println!("cargo:rustc-link-search=native={}", shared.display());
    println!("cargo:rustc-link-lib=static={uniq}");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=CFLAGS");
    if cpp {
        let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
        let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
        let std_lib = std::env::var("CXXSTDLIB").ok().unwrap_or_else(|| {
            match os.as_str() {
                _ if env == "msvc" => "",
                "macos" | "ios" | "tvos" | "watchos" | "freebsd" | "openbsd" | "android"
                | "wasi" | "emscripten" => "c++",
                _ => "stdc++",
            }
            .to_string()
        });
        if !std_lib.is_empty() {
            println!("cargo:rustc-link-lib={std_lib}");
        }
    }
}
// END SHARED LINK
