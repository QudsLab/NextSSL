//! Generated wiring. Compiles the verbatim upstream sources in two passes: pass 1 finds every
//! global symbol the code defines (C++ free functions by their plain name), pass 2 force-includes a
//! header that renames each of them to `nextssl__nts_kem_13_136__<name>` (no two upstreams can collide).
//! C and C++ sources are built separately (cc `.cpp(true)` only for the C++ set).
//! `NEXTSSL_C_SANITIZE=1` adds ASan/UBSan(trap).
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

const SOURCES: &[&str] = &[
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/additive_fft.c",
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/berlekamp_massey.c",
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/ff.c",
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/keccak.c",
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/kem.c",
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/m4r.c",
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/matrix_ff2.c",
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/nts_kem.c",
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/polynomial.c",
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/random.c",
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136/stack.c",
    "shim.c",
];
const CPP_SOURCES: &[&str] = &[];
const INCLUDES: &[&str] = &[
    "upstream/submission/Reference_Implementation/kem/nts_kem_13_136",
    "compat",
];
const DEFINES: &[(&str, &str)] = &[("NIST_DRBG_AES", "1")];
const PREFIX: &str = "nextssl__nts_kem_13_136__";

fn base(cpp: bool) -> cc::Build {
    let mut b = cc::Build::new();
    // Plain `char` is unsigned on Linux ARM but signed on x86, Windows, Apple and wasm, where the
    // upstreams were written and tested; make it signed everywhere (identical code on those targets).
    if !b.get_compiler().is_like_msvc() {
        b.flag("-fsigned-char");
    }
    // The upstream needs GNU C (variable-length arrays, __int128 or asm), which cl.exe cannot compile. On MSVC
    // targets it is compiled with clang-cl instead: same ABI and object format, linked by link.exe.
    if b.get_compiler().is_like_msvc() {
        b.compiler(clang_cl());
        // cl.exe merges C tentative definitions (common symbols); clang-cl defaults to -fno-common.
        b.flag("/clang:-fcommon");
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
        b.include(up(i));
    }
    for (k, v) in DEFINES {
        b.define(k, if v.is_empty() { None } else { Some(*v) });
    }
    for s in if cpp { CPP_SOURCES } else { SOURCES } {
        b.file(up(s));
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
        (false, SOURCES.is_empty(), "probe", "nextssl_nts_kem_13_136"),
        (
            true,
            CPP_SOURCES.is_empty(),
            "probe_cpp",
            "nextssl_nts_kem_13_136_cpp",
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
    println!("cargo:rerun-if-changed=upstream");
    println!("cargo:rerun-if-changed=compat");
    println!("cargo:rerun-if-changed=shim.c");
    if std::path::Path::new("shim.cpp").exists() {
        println!("cargo:rerun-if-changed=shim.cpp");
    }
    println!("cargo:rerun-if-changed=upstream.patches");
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
        "this algorithm's C upstream needs clang-cl on MSVC targets (GNU C: variable-length arrays, __int128 or inline asm): \
         install LLVM or set NEXTSSL_CLANG_CL to clang-cl.exe"
    );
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

// BEGIN UPSTREAM PATCHES (upstream.patches, listed in docs/UPSTREAM_CHANGES.md)
/// A path under `upstream/` mapped into the patched copy of the tree; other paths are unchanged.
fn up(p: &str) -> PathBuf {
    match p.strip_prefix("upstream") {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            patched_upstream().join(rest.trim_start_matches('/'))
        }
        _ => PathBuf::from(p),
    }
}

/// Copy of upstream/ in OUT_DIR with the replacements of `upstream.patches` applied; the files on
/// disk stay verbatim. Each patch names a file, the exact text to find, how many times it occurs
/// and its replacement; any other count stops the build, so a changed upstream is never patched
/// blindly. The reason for every patch is in upstream.patches and docs/UPSTREAM_CHANGES.md.
fn patched_upstream() -> &'static std::path::Path {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let dst = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("patched-upstream");
        let _ = std::fs::remove_dir_all(&dst);
        copy_tree(std::path::Path::new("upstream"), &dst);
        let spec = std::fs::read_to_string("upstream.patches").expect("read upstream.patches");
        for p in parse_patches(&spec) {
            let rel = p
                .file
                .strip_prefix("upstream/")
                .expect("patch file under upstream/");
            let path = dst.join(rel);
            let text = std::fs::read_to_string(&path).expect("read patched file");
            let n = text.matches(p.find.as_str()).count();
            assert_eq!(
                n, p.count,
                "{}: `{}` occurs {n} times, expected {}",
                p.file, p.find, p.count
            );
            std::fs::write(&path, text.replace(p.find.as_str(), p.replace.as_str()))
                .expect("write patched file");
        }
        dst
    })
}

struct Patch {
    file: String,
    count: usize,
    find: String,
    replace: String,
}

/// `patch:` starts a record; `file:`, `count:`, `find:` and `replace:` follow (the value is the
/// rest of the line after `key: `). `why:` lines and lines starting with `#` are documentation.
fn parse_patches(spec: &str) -> Vec<Patch> {
    let mut out: Vec<Patch> = Vec::new();
    for line in spec.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("patch:") {
            out.push(Patch {
                file: String::new(),
                count: 0,
                find: String::new(),
                replace: String::new(),
            });
        } else if let Some(p) = out.last_mut() {
            if let Some(v) = line.strip_prefix("file: ") {
                p.file = v.to_string();
            } else if let Some(v) = line.strip_prefix("count: ") {
                p.count = v.parse().expect("count is a number");
            } else if let Some(v) = line.strip_prefix("find: ") {
                p.find = v.to_string();
            } else if let Some(v) = line.strip_prefix("replace: ") {
                p.replace = v.to_string();
            }
        }
    }
    for p in &out {
        assert!(
            !p.file.is_empty() && p.count > 0 && !p.find.is_empty(),
            "upstream.patches: incomplete record"
        );
    }
    out
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("create patched tree");
    for e in std::fs::read_dir(from).expect("read upstream dir") {
        let e = e.expect("dir entry");
        let target = to.join(e.file_name());
        if e.file_type().expect("file type").is_dir() {
            copy_tree(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).expect("copy upstream file");
        }
    }
}
