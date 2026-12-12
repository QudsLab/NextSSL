//! Generated wiring. Compiles the verbatim PQClean sources in two passes: pass 1 finds every
//! global symbol the C code defines, pass 2 force-includes a header that renames each of them to
//! `nextssl__ge_mss__<name>` (no two upstreams can collide). `NEXTSSL_C_SANITIZE=1` adds ASan/UBSan(trap).
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

const SOURCES: &[&str] = &[
    "upstream/gemss128/arith_gf2n.c",
    "upstream/gemss128/changeVariablesMQS_gf2.c",
    "upstream/gemss128/chooseRootHFE_gf2nx.c",
    "upstream/gemss128/convMQS_gf2.c",
    "upstream/gemss128/conv_gf2nx.c",
    "upstream/gemss128/determinantn_gf2.c",
    "upstream/gemss128/determinantnv_gf2.c",
    "upstream/gemss128/div_gf2nx.c",
    "upstream/gemss128/dotProduct_gf2n.c",
    "upstream/gemss128/evalMQS_gf2.c",
    "upstream/gemss128/evalMQShybrid_gf2.c",
    "upstream/gemss128/evalMQSnocst_gf2.c",
    "upstream/gemss128/evalMQSnocst_quo_gf2.c",
    "upstream/gemss128/evalMQSv_gf2.c",
    "upstream/gemss128/evalMQnocst_gf2.c",
    "upstream/gemss128/findRootsSplit_gf2nx.c",
    "upstream/gemss128/findRoots_gf2nx.c",
    "upstream/gemss128/frobeniusMap_gf2nx.c",
    "upstream/gemss128/gcd_gf2nx.c",
    "upstream/gemss128/genCanonicalBasis_gf2n.c",
    "upstream/gemss128/genSecretMQS_gf2.c",
    "upstream/gemss128/initListDifferences_gf2nx.c",
    "upstream/gemss128/initMatrixId_gf2.c",
    "upstream/gemss128/invMatrixn_gf2.c",
    "upstream/gemss128/invMatrixnv_gf2.c",
    "upstream/gemss128/inv_gf2n.c",
    "upstream/gemss128/matVecProduct_gf2.c",
    "upstream/gemss128/mixEquationsMQS_gf2.c",
    "upstream/gemss128/mul_gf2x.c",
    "upstream/gemss128/predicate.c",
    "upstream/gemss128/printHFE.c",
    "upstream/gemss128/print_gf2x.c",
    "upstream/gemss128/quickSort_gf2n.c",
    "upstream/gemss128/randMatrix_gf2.c",
    "upstream/gemss128/rand_gf2nx.c",
    "upstream/gemss128/rem_gf2n.c",
    "upstream/gemss128/rem_gf2x.c",
    "upstream/gemss128/sign.c",
    "upstream/gemss128/signHFE.c",
    "upstream/gemss128/sign_keypairHFE.c",
    "upstream/gemss128/sign_openHFE.c",
    "upstream/gemss128/sqr_gf2nx.c",
    "upstream/gemss128/sqr_gf2x.c",
    "upstream/gemss128/vecMatProduct_gf2.c",
    "upstream/xkcp/KeccakHash.c",
    "upstream/xkcp/SP800-185.c",
    "upstream/xkcp/SimpleFIPS202.c",
    "upstream/xkcp/KeccakSponge.c",
    "upstream/xkcp/KeccakP-1600-opt64.c",
    "shim.c",
];
const INCLUDES: &[&str] = &[
    "upstream/gemss128",
    "upstream/xkcp",
    "compat/xkcp",
    "compat",
];
const PREFIX: &str = "nextssl__ge_mss__";

fn base() -> cc::Build {
    let mut b = cc::Build::new();
    // XKCP (KeccakP-1600-opt64.c): XOR byte-wise when a pointer is not 8-byte aligned, the upstream's own
    // option; the 64-bit path on unaligned data is undefined behaviour (UBSan, CI run 47835345055).
    b.define("NO_MISALIGNED_ACCESSES", None);
    // GCC adds a note (-Wpsabi) to every function that passes a 32-byte vector by value without AVX:
    // the ABI for that changed in GCC 4.6. The library is built and called by one compiler, so the two
    // ABIs never meet and the note says nothing about this build; clang does not emit it.
    if b.get_compiler().is_like_gnu() && !b.get_compiler().is_like_clang() {
        b.flag("-Wno-psabi");
    }
    // Plain `char` is unsigned on Linux ARM but signed on x86, Windows, Apple and wasm, where the
    // upstreams were written and tested; make it signed everywhere (identical code on those targets).
    if !b.get_compiler().is_like_msvc() {
        b.flag("-fsigned-char");
    }
    // Windows ARM64: cl.exe predefines neither __LITTLE_ENDIAN__ nor _M_X64, so brg_endian.h finds no byte order
    // (#error). clang predefines __LITTLE_ENDIAN__ 1 on every little-endian target; do the same here only.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64")
    {
        b.define("__LITTLE_ENDIAN__", Some("1"));
    }
    // LLP64 (Windows: `long` is 32 bits). upstream.patches "llp64-*" route the literals and builtins that must be 64-bit
    // through these names: the same token as before on every other target, the long long form on Windows.
    {
        // `long` is 32 bits on Windows (LLP64) and on every 32-bit target (wasm32 is ILP32: CI run 48090105951,
        // the same 1UL shifts failed there); LP64 targets keep the upstream token.
        let llp64 = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
            || std::env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("32");
        for (k, other, win) in [
            ("NEXTSSL_1UL", "1UL", "1ULL"),
            ("NEXTSSL_0UL", "0UL", "0ULL"),
            ("NEXTSSL_1L", "1L", "1LL"),
            ("NEXTSSL_ULONG", "unsigned long", "unsigned long long"),
            (
                "NEXTSSL_popcountl",
                "__builtin_popcountl",
                "__builtin_popcountll",
            ),
            ("NEXTSSL_ctzl", "__builtin_ctzl", "__builtin_ctzll"),
            ("NEXTSSL_clzl", "__builtin_clzl", "__builtin_clzll"),
            ("NEXTSSL_parityl", "__builtin_parityl", "__builtin_parityll"),
            ("NEXTSSL_ffsl", "__builtin_ffsl", "__builtin_ffsll"),
        ] {
            b.define(k, Some(if llp64 { win } else { other }));
        }
    }
    if b.get_compiler().is_like_msvc() {
        // GNU C upstream (operators on vector types): cl.exe cannot compile it. Same ABI and object format.
        b.compiler(clang_cl());
        b.flag("/clang:-fcommon");
    }
    // Pin the C dialect: GCC 15 defaults to C23, where `int f()` means no parameters; that breaks
    // K&R-era upstreams. gnu17 is the dialect these sources were written against.
    if !b.get_compiler().is_like_msvc() {
        b.flag("-std=gnu17");
    }
    b.warnings(false).opt_level(2);
    // The upstream is written with x86 intrinsics (SSE2, PCLMULQDQ). They come from SIMDe
    // (third_party/simde/x86-shim, portable C) on every target, so no CPU feature is required at run time.
    {
        let root = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("../../../..");
        b.include(root.join("third_party/simde/x86-shim"));
        println!(
            "cargo:rerun-if-changed={}",
            root.join("third_party/simde").display()
        );
    }
    // Force-included preamble: tell the upstream the SSE2 and PCLMULQDQ intrinsics exist (SIMDe provides them).
    // MSVC targets: SIMDe's portable _mm_loadu_si128 reads through a packed struct, but clang-cl lays records out the
    // MSVC way, where packing does not lower the 16-byte alignment of the vector member, so the "unaligned" load
    // became movdqa and faulted on 8-byte-aligned words (STATUS_ACCESS_VIOLATION in keygen, CI 48090105951
    // windows-x64). On MSVC targets the load goes through memcpy instead, which is what loadu means.
    let mut pre = String::from(
        "#define SIMDE_NO_NATIVE 1\n#ifndef __SSE__\n#define __SSE__ 1\n#endif\n#ifndef __SSE2__\n#define __SSE2__ 1\n#endif\n#ifdef _MSC_VER\n#include <string.h>\n#include <emmintrin.h>\n#define _mm_cvtsi128_si64x _mm_cvtsi128_si64\n#undef _mm_loadu_si128\n#define _mm_loadu_si128(p) nextssl_loadu_si128(p)\nstatic __inline __m128i nextssl_loadu_si128(const void *p) { __m128i r; memcpy(&r, p, sizeof r); return r; }\n#endif\n#ifndef __PCLMUL__\n#define __PCLMUL__ 1\n#endif\n",
    );
    {
        let h = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("nextssl_pre.h");
        std::fs::write(&h, pre.as_bytes()).unwrap();
        pre.clear();
        if b.get_compiler().is_like_msvc() {
            b.flag(format!("/FI{}", h.display()));
        } else {
            b.flag("-include").flag(h.to_str().unwrap());
        }
    }
    // NS-FIX win-uint: UINT clashes with windows.h.
    if b.get_compiler().is_like_msvc() {
        b.flag("/FIcompat/ns_msvc_uint.h");
    }
    // NS-FIX crt-stdio: UCRT stdio is declared, not defined inline, so it is not renamed with the upstream symbols.
    if b.get_compiler().is_like_msvc() {
        b.define("_NO_CRT_STDIO_INLINE", None);
        println!("cargo:rustc-link-lib=legacy_stdio_definitions");
    }
    for i in INCLUDES {
        b.include(up(i));
    }
    for s in SOURCES {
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
    b.compile("nextssl_ge_mss");
    println!("cargo:rerun-if-env-changed=NEXTSSL_C_SANITIZE");
    if std::path::Path::new("upstream").exists() {
        println!("cargo:rerun-if-changed=upstream");
        println!("cargo:rerun-if-changed=compat");
    }
    if std::path::Path::new("shim.c").exists() {
        println!("cargo:rerun-if-changed=shim.c");
    }
    println!("cargo:rerun-if-changed=upstream.patches");
    println!("cargo:rerun-if-changed=build.rs");
}

fn clang_cl() -> std::path::PathBuf {
    println!("cargo:rerun-if-env-changed=NEXTSSL_CLANG_CL");
    if let Some(p) = std::env::var_os("NEXTSSL_CLANG_CL") {
        return std::path::PathBuf::from(p);
    }
    let mut dirs: Vec<std::path::PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.push(std::path::PathBuf::from(r"C:\Program Files\LLVM\bin"));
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
