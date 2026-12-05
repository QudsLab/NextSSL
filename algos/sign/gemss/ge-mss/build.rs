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
    let mut pre = String::from(
        "#define SIMDE_NO_NATIVE 1\n#ifndef __SSE__\n#define __SSE__ 1\n#endif\n#ifndef __SSE2__\n#define __SSE2__ 1\n#endif\n#ifdef _MSC_VER\n#include <emmintrin.h>\n#define _mm_cvtsi128_si64x _mm_cvtsi128_si64\n#endif\n#ifndef __PCLMUL__\n#define __PCLMUL__ 1\n#endif\n",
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
    ];
    P.iter().any(|p| n.starts_with(p))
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
    }
    if std::path::Path::new("shim.c").exists() {
        println!("cargo:rerun-if-changed=shim.c");
    }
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
