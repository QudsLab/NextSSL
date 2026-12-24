//! Generated wiring. Compiles the verbatim PQClean sources in two passes: pass 1 finds every
//! global symbol the C code defines, pass 2 force-includes a header that renames each of them to
//! `nextssl__sqisign_lvl5_r1__<name>` (no two upstreams can collide). `NEXTSSL_C_SANITIZE=1` adds ASan/UBSan(trap).
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

const SOURCES: &[&str] = &[
    "shim.c",
    "compat/gmp_stubs.c",
    "upstream/mini-gmp/mini-gmp.c",
    "upstream/mini-gmp/mini-mpq.c",
    "upstream/mini-gmp/mini-gmp-extra.c",
    "upstream/Reference_Implementation/src/sqisign.c",
    "upstream/Reference_Implementation/src/nistapi/lvl5/api.c",
    "upstream/Reference_Implementation/src/common/generic/fips202.c",
    "upstream/Reference_Implementation/src/common/generic/aes_c.c",
    "upstream/Reference_Implementation/src/common/generic/mem.c",
    "upstream/Reference_Implementation/src/intbig/ref/generic/intbig.c",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/algebra.c",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/ideal.c",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/dim4.c",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/dim2.c",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/integers.c",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/lattice.c",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/finit.c",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/printer.c",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/lll.c",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/matkermod.c",
    "upstream/Reference_Implementation/src/ec/ref/ecx/poly-mul.c",
    "upstream/Reference_Implementation/src/ec/ref/ecx/poly-redc.c",
    "upstream/Reference_Implementation/src/ec/ref/ecx/ec.c",
    "upstream/Reference_Implementation/src/ec/ref/ecx/tedwards.c",
    "upstream/Reference_Implementation/src/ec/ref/ecx/kps.c",
    "upstream/Reference_Implementation/src/ec/ref/ecx/xisog.c",
    "upstream/Reference_Implementation/src/ec/ref/ecx/xeval.c",
    "upstream/Reference_Implementation/src/ec/ref/ecx/isog_chains.c",
    "upstream/Reference_Implementation/src/ec/ref/ecx/basis.c",
    "upstream/Reference_Implementation/src/gf/ref/lvl5/fp_p318233.c",
    "upstream/Reference_Implementation/src/gf/ref/lvl5/fp.c",
    "upstream/Reference_Implementation/src/gf/ref/lvl5/fp2.c",
    "upstream/Reference_Implementation/src/id2iso/ref/id2isox/id2iso.c",
    "upstream/Reference_Implementation/src/klpt/ref/klptx/eichler.c",
    "upstream/Reference_Implementation/src/klpt/ref/klptx/equiv.c",
    "upstream/Reference_Implementation/src/klpt/ref/klptx/klpt.c",
    "upstream/Reference_Implementation/src/klpt/ref/klptx/tools.c",
    "upstream/Reference_Implementation/src/precomp/ref/lvl5/torsion_constants.c",
    "upstream/Reference_Implementation/src/precomp/ref/lvl5/quaternion_data.c",
    "upstream/Reference_Implementation/src/precomp/ref/lvl5/endomorphism_action.c",
    "upstream/Reference_Implementation/src/precomp/ref/lvl5/klpt_constants.c",
    "upstream/Reference_Implementation/src/protocols/ref/protocolsx/sign.c",
    "upstream/Reference_Implementation/src/protocols/ref/protocolsx/verif.c",
    "upstream/Reference_Implementation/src/protocols/ref/protocolsx/keygen.c",
    "upstream/Reference_Implementation/src/protocols/ref/protocolsx/encode.c",
];
const INCLUDES: &[&str] = &[
    "compat",
    "upstream/mini-gmp",
    "upstream/Reference_Implementation/include",
    "upstream/Reference_Implementation/src/common/generic/include",
    "upstream/Reference_Implementation/src/ec/ref/include",
    "upstream/Reference_Implementation/src/gf/ref/lvl5/include",
    "upstream/Reference_Implementation/src/id2iso/ref/include",
    "upstream/Reference_Implementation/src/intbig/ref/generic/include",
    "upstream/Reference_Implementation/src/klpt/ref/include",
    "upstream/Reference_Implementation/src/klpt/ref/klptx",
    "upstream/Reference_Implementation/src/nistapi/lvl5",
    "upstream/Reference_Implementation/src/precomp/ref/lvl5/include",
    "upstream/Reference_Implementation/src/protocols/ref/include",
    "upstream/Reference_Implementation/src/quaternion/ref/generic",
    "upstream/Reference_Implementation/src/quaternion/ref/generic/include",
];
const PREFIX: &str = "nextssl__sqisign_lvl5_r1__";

/// A lone `long` becomes `long long`; `long long` stays as it is. Works on bytes (the files are UTF-8
/// with non-ASCII only in comments; `long` is ASCII, so boundaries are never split).
fn lp64_text(text: &str) -> String {
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let b = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len() + 1024);
    let mut i = 0;
    while i < b.len() {
        let is_long = b[i..].starts_with(b"long")
            && (i == 0 || !ident(b[i - 1]))
            && !b.get(i + 4).is_some_and(|&c| ident(c));
        if is_long {
            let rest = text[i + 4..].trim_start();
            let prev = text[..i].trim_end();
            if rest.starts_with("long") || prev.ends_with("long") {
                out.extend_from_slice(b"long");
            } else {
                out.extend_from_slice(b"long long");
            }
            i += 4;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).expect("LP64 copy stays UTF-8")
}

fn base() -> cc::Build {
    let mut b = cc::Build::new();
    // Plain `char` is unsigned on Linux ARM but signed on x86, Windows, Apple and wasm, where the
    // upstreams were written and tested; make it signed everywhere (identical code on those targets).
    if !b.get_compiler().is_like_msvc() {
        b.flag("-fsigned-char");
    }
    // The upstream needs GNU C (variable-length arrays, __int128, asm or GNU extensions), which cl.exe cannot
    // compile. On MSVC targets it is compiled with clang-cl instead: same ABI and object format, linked by link.exe.
    if b.get_compiler().is_like_msvc() {
        b.compiler(clang_cl());
        // cl.exe merges C tentative definitions (common symbols); clang-cl defaults to -fno-common.
        b.flag("/clang:-fcommon");
    }
    if b.get_compiler().is_like_msvc() {
        b.flag(format!(
            "/FI{}/compat/ns_msvc_pre.h",
            std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR")
        ));
    }
    // Pin the C dialect: GCC 15 defaults to C23, where `int f()` means no parameters; that breaks
    // K&R-era upstreams. gnu17 is the dialect these sources were written against.
    if !b.get_compiler().is_like_msvc() {
        b.flag("-std=gnu17");
    }
    b.warnings(false).opt_level(2);
    // The reference relies on wrapping signed arithmetic (UBSan: signed integer overflow in dpe.h) and aliased
    // byte/word access; at -O2 that is undefined behaviour and breaks the arithmetic asserts.
    if !b.get_compiler().is_like_msvc() {
        b.flag_if_supported("-fwrapv");
        b.flag_if_supported("-fno-strict-aliasing");
    }
    // Upstream's own configuration (Reference_Implementation CMake: build type "ref", GMP_LIBRARY=MINI, sign enabled).
    // GF radix: 64 on 64-bit targets (HAVE_UINT128 where the compiler has __uint128_t; MSVC takes the _umul128 path of mp.c),
    // and on wasm32: the round-1 field files hold 64-bit limbs only (fp.c uses uint64_t tables, the fiat code __int128),
    // which Clang supports there. mini-gmp's limb is `unsigned long`: 32 bits on Windows and 32-bit targets, 64 elsewhere.
    let w64 = std::env::var("CARGO_CFG_TARGET_POINTER_WIDTH").is_ok_and(|v| v == "64")
        || std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|v| v == "wasm32");
    let msvc_like = b.get_compiler().is_like_msvc();
    for d in [
        "SQISIGN_BUILD_TYPE_REF",
        "SQISIGN_GF_IMPL_REF",
        "ENABLE_SIGN",
        "MINI_GMP",
    ] {
        b.define(d, None);
    }
    // GMP defines it in gmp.h; mini-mpq.c needs it and mini-gmp.h does not export it.
    b.define("GMP_LIMB_MAX", "(~(mp_limb_t)0)");
    b.define("SQISIGN_VARIANT", Some("lvl5"));
    b.define("GMP_LIMB_BITS", Some("64"));
    if std::env::var("CARGO_CFG_UNIX").is_ok() {
        b.define("TARGET_OS_UNIX", None);
    }
    if w64 {
        b.define("RADIX_64", None);
        if !msvc_like {
            b.define("HAVE_UINT128", None);
        }
    } else {
        b.define("RADIX_32", None);
    }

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
        // Export the API under its plain NIST name (strip upstream's sqisign_lvl5_r1_ref_ namespace).
        let short = s
            .strip_prefix("sqisign_lvl5_r1_ref_")
            .filter(|r| r.starts_with("crypto_sign"))
            .unwrap_or(s);
        writeln!(f, "#define {s} {PREFIX}{short}").unwrap();
    }
    drop(f);
    let mut b = base();
    if b.get_compiler().is_like_msvc() {
        b.flag(format!("/FI{}", hdr.display()));
    } else {
        b.flag("-include").flag(hdr.to_str().unwrap());
    }
    link_shared(&mut b, "nextssl_sqisign_lvl5_r1", false);
    println!("cargo:rerun-if-env-changed=NEXTSSL_C_SANITIZE");
    println!("cargo:rerun-if-changed=upstream");
    println!("cargo:rerun-if-changed=compat");
    println!("cargo:rerun-if-changed=shim.c");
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
        // LLP64 and 32-bit targets: the round-1 code and mini-gmp were written for a 64-bit `long` (with a 32-bit one key
        // generation fails an assertion and some published level-3 signatures do not verify). The patched copy spells every
        // lone `long` as `long long`; LP64 targets compile the verbatim files.
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
            || std::env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("32")
        {
            widen(&dst);
        }
        dst
    })
}

fn widen(dir: &std::path::Path) {
    for e in std::fs::read_dir(dir).expect("read patched dir") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            widen(&p);
        } else if p.extension().is_some_and(|x| x == "c" || x == "h") {
            let t = String::from_utf8_lossy(&std::fs::read(&p).expect("read source")).into_owned();
            assert!(
                !t.contains("long double"),
                "{}: `long double` would be rewritten",
                p.display()
            );
            std::fs::write(&p, lp64_text(&t)).expect("write LP64 copy");
        }
    }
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
