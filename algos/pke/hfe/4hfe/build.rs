//! Generated wiring. Compiles the verbatim upstream sources in two passes: pass 1 finds every
//! global symbol the code defines (C++ free functions by their plain name), pass 2 force-includes a
//! header that renames each of them to `nextssl__4hfe__<name>` (no two upstreams can collide).
//! C and C++ sources are built separately (cc `.cpp(true)` only for the C++ set).
//! `NEXTSSL_C_SANITIZE=1` adds ASan/UBSan(trap).
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

const SOURCES: &[&str] = &[
    "compat/ns_crand.c",
    "compat/hash_sha256.c",
    "shim.c",
    "compat/salsa_xor.c",
    "compat/salsa_core.c",
];
const CPP_SOURCES: &[&str] = &["upstream/ref/HFE-test.cpp", "upstream/ref/useshort.cpp"];
const INCLUDES: &[&str] = &["compat", "upstream/ref"];
const DEFINES: &[(&str, &str)] = &[];
const PREFIX: &str = "nextssl__4hfe__";

/// clang-cl for MSVC targets: `NEXTSSL_CLANG_CL`, then PATH, then the LLVM installer's default
/// directory. There is no fallback to cl.exe (it cannot compile this upstream).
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
        "this algorithm's C upstream needs clang-cl on MSVC targets (C99 variable-length arrays): \
         install LLVM or set NEXTSSL_CLANG_CL to clang-cl.exe"
    );
}

fn base(cpp: bool) -> cc::Build {
    let mut b = cc::Build::new();
    // GCC adds a note (-Wpsabi) to every function that passes a 32-byte vector by value without AVX:
    // the ABI for that changed in GCC 4.6. The library is built and called by one compiler, so the two
    // ABIs never meet and the note says nothing about this build; clang does not emit it.
    if b.get_compiler().is_like_gnu() && !b.get_compiler().is_like_clang() {
        b.flag("-Wno-psabi");
    }
    // Plain `char` is unsigned on Linux ARM but signed on x86, Windows and Apple, where the
    // upstreams were written and tested (Khichidi-1's `char i; i >= 0` loop never ends unsigned).
    if !b.get_compiler().is_like_msvc() {
        b.flag("-fsigned-char");
    }
    // Pin the C dialect: GCC 15 defaults to C23, where `int f()` means no parameters; that breaks
    // K&R-era upstreams. gnu17 is the dialect these sources were written against.
    if !cpp && !b.get_compiler().is_like_msvc() {
        b.flag("-std=gnu17");
    }
    // The C++ code predates C++17 (`register`).
    if cpp && !b.get_compiler().is_like_msvc() {
        b.flag("-std=gnu++14");
        b.flag_if_supported("-Wno-register");
    }
    // x86 SSE2 intrinsics: off x86 (wasm32, aarch64) the headers come from SIMDe (third_party/simde/x86-shim, portable C).
    if !matches!(
        std::env::var("CARGO_CFG_TARGET_ARCH").as_deref(),
        Ok("x86_64") | Ok("x86")
    ) {
        let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../../..");
        b.include(root.join("third_party/simde/x86-shim"));
        nextssl_cbuild::directive!(
            "cargo:rerun-if-changed={}",
            root.join("third_party/simde").display()
        );
    }
    // Shared minimal OpenSSL (crates/nextssl-ossl-min): its <openssl/...> headers come FIRST on the include path.
    b.include(
        std::env::var_os("DEP_NEXTSSL_OSSL_MIN_INCLUDE")
            .expect("DEP_NEXTSSL_OSSL_MIN_INCLUDE (nextssl-ossl-min dependency)"),
    );
    // nextssl-ossl-min renames every OpenSSL name to nextssl_ossl_*; forced in front so code that declares an
    // OpenSSL function itself (without its header) uses the renamed name too.
    {
        let rename =
            std::path::PathBuf::from(std::env::var_os("DEP_NEXTSSL_OSSL_MIN_INCLUDE").unwrap())
                .join("openssl")
                .join("nextssl_ossl_rename.h");
        if b.get_compiler().is_like_msvc() {
            b.flag(format!("/FI{}", rename.display()));
        } else {
            b.flag("-include").flag(rename.to_str().unwrap());
        }
    }
    // The C++ code uses GCC attributes, which cl.exe cannot compile: clang-cl on MSVC targets.
    if b.get_compiler().is_like_msvc() {
        b.compiler(clang_cl());
        if matches!(
            std::env::var("CARGO_CFG_TARGET_ARCH").as_deref(),
            Ok("x86_64") | Ok("x86")
        ) {
            b.flag("/clang:-mssse3");
        }
    }
    b.warnings(false).opt_level(2);
    if !b.get_compiler().is_like_msvc() {
        b.flag_if_supported("-fno-strict-aliasing");
    }
    // SSSE3 byte shuffles: GCC and Clang need the feature enabled on x86 (cl.exe always has the intrinsics).
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("wasm32")
        && !b.get_compiler().is_like_msvc()
    {
        b.flag_if_supported("-mssse3");
    }
    if cpp {
        b.cpp(true);
    }
    if b.get_compiler().is_like_msvc() {
        b.flag("/FInextssl_pre.h");
    } else {
        b.flag("-include").flag("nextssl_pre.h");
    }
    // NS-FIX simde-msvc: upstream passes a variable to _mm_alignr_epi8; SIMDe accepts it (MSVC targets, as off x86).
    if b.get_compiler().is_like_msvc() {
        let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../../..");
        b.include(root.join("third_party/simde/x86-shim"));
        b.define("SIMDE_NO_NATIVE", None);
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
            // A Mach-O common symbol (tentative definition, -fcommon) is N_UNDF with its size as the
            // value: object reports it undefined, so it counts as defined when its address is not 0
            // (CI run 45581879065: macOS SPHINCS+ crates shared one unrenamed `state_seeded`).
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
            // Itanium-mangled C++ name: rename the outermost identifier, i.e. a free function
            // (`_Z<len><name>`) or the class of a member, vtable, typeinfo or thunk
            // (`_ZN[rVK]<len><class>`, `_ZTV/_ZTI/_ZTS<len><class>`, `_ZTh/_ZTv<offsets>_N..`).
            // std names (`_ZNSt..`, `_ZSt..`) have no length digit there and are left alone.
            // MSVC-mangled C++ name (`?name@scope@@...`): the outermost identifier, as for the Itanium names below.
            if n.starts_with('?') {
                if let Some(id) = msvc_outermost(n) {
                    if !toolchain_name(id) && !id.starts_with("nextssl__") {
                        out.insert(id.to_string());
                    }
                }
                continue;
            }
            if let Some(r) = n.strip_prefix("_Z").map(|r| {
                let r = ["TV", "TI", "TS"]
                    .iter()
                    .find_map(|p| r.strip_prefix(p))
                    .or_else(|| {
                        r.strip_prefix("Th")
                            .or_else(|| r.strip_prefix("Tv"))
                            .map(|t| {
                                t.trim_start_matches(|c: char| {
                                    c == 'n' || c == '_' || c.is_ascii_digit()
                                })
                            })
                    })
                    .unwrap_or(r);
                r.strip_prefix('N')
                    .map(|t| t.trim_start_matches(['r', 'V', 'K']))
                    .unwrap_or(r)
            }) {
                if !r.as_bytes().first().is_some_and(|c| c.is_ascii_digit()) {
                    continue;
                }
                let digits: String = r.chars().take_while(|c| c.is_ascii_digit()).collect();
                let len: usize = digits.parse().unwrap_or(0);
                let rest = &r[digits.len()..];
                if len > 0 && rest.len() >= len {
                    let id = &rest[..len];
                    if !toolchain_name(id)
                        && !id.starts_with("nextssl__")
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
    // Compiles the upstream, or reuses the identical result of an earlier build when CI enables the
    // cache (NEXTSSL_C_CACHE); see crates/nextssl-cbuild.
    nextssl_cbuild::cached(build_main);
}

fn build_main() {
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let sets = [
        (false, SOURCES.is_empty(), "probe", "nextssl_4hfe"),
        (
            true,
            CPP_SOURCES.is_empty(),
            "probe_cpp",
            "nextssl_4hfe_cpp",
        ),
    ];
    let mut objs = Vec::new();
    for (cpp, empty, dir, _) in sets {
        if empty {
            continue;
        }
        let mut probe = base(cpp);
        // C only lists the defined globals at -O0 (the set does not depend on the level);
        // C++ inline and template code can differ per level, so C++ probes at the real one.
        if !cpp {
            probe.opt_level(0);
        }
        probe.out_dir(out.join(dir));
        std::fs::create_dir_all(out.join(dir)).unwrap();
        objs.extend(probe.compile_intermediates());
    }
    let mut syms = defined_symbols(&objs);
    let hdr = out.join("nextssl_prefix.h");
    // ASan builds of this C++ code emit a `monomial<N>` member the probe does not (CI run 47835345055,
    // asan 3/3): any global the final pass defines that the probe missed is added to the prefix
    // header and the final pass runs again, so every global ends up renamed.
    for _ in 0..3 {
        write_prefix(&hdr, &syms);
        final_pass(&hdr);
        let missed = missed_globals(&out);
        if missed.is_empty() {
            break;
        }
        syms.extend(missed);
    }
    // The final objects must define no global the -O0 probe missed (see check_prefixed).
    check_prefixed(&out);
    nextssl_cbuild::directive!("cargo:rerun-if-env-changed=NEXTSSL_C_SANITIZE");

    if std::path::Path::new("upstream").exists() {
        nextssl_cbuild::directive!("cargo:rerun-if-changed=upstream");
        nextssl_cbuild::directive!("cargo:rerun-if-changed=upstream.patches");
    }
    if std::path::Path::new("shim.c").exists() {
        nextssl_cbuild::directive!("cargo:rerun-if-changed=shim.c");
    }
    if std::path::Path::new("shim.cpp").exists() {
        nextssl_cbuild::directive!("cargo:rerun-if-changed=shim.cpp");
    }
    nextssl_cbuild::directive!("cargo:rerun-if-changed=compat");
    nextssl_cbuild::directive!("cargo:rerun-if-changed=build.rs");
}

fn write_prefix(hdr: &std::path::Path, syms: &BTreeSet<String>) {
    let mut f = std::fs::File::create(hdr).unwrap();
    for s in syms {
        writeln!(f, "#define {s} {PREFIX}{s}").unwrap();
    }
    drop(f);
}

fn final_pass(hdr: &std::path::Path) {
    let sets = [
        (false, SOURCES.is_empty(), "nextssl_4hfe"),
        (true, CPP_SOURCES.is_empty(), "nextssl_4hfe_cpp"),
    ];
    // GNU ld scans static archives once, left to right, and the C and C++ sets of this crate call
    // each other (CI run 47370651978, arm64 lib tests: undefined crypto_hash_sha256 / blake2b /
    // evalMQnocst). The C objects therefore go into the C++ archive: one library, no link order.
    let mut c_objs = Vec::new();
    for (cpp, empty, lib) in sets {
        if empty {
            continue;
        }
        let mut b = base(cpp);
        if b.get_compiler().is_like_msvc() {
            b.flag(format!("/FI{}", hdr.display()));
        } else {
            b.flag("-include").flag(hdr.to_str().unwrap());
        }
        if !cpp {
            // The flags link_shared would add (see there), then objects only.
            if !b.get_compiler().is_like_msvc() {
                b.flag("-fwrapv");
            } else if b.get_compiler().is_like_clang_cl() {
                b.flag("/clang:-fwrapv");
            }
            c_objs = b.cargo_metadata(false).compile_intermediates();
            continue;
        }
        for o in &c_objs {
            b.object(o);
        }
        link_shared(&mut b, lib, cpp);
    }
}

// BEGIN SHARED LINK (cargo xtask build-link)
// Compiles `b`, then publishes the static library into one directory shared by every C-backed
// algorithm (see xtask/src/buildlink.rs). The library is renamed `<lib>_<hash>` so names stay unique.
fn link_shared(b: &mut cc::Build, lib: &str, cpp: bool) {
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    // Signed overflow and shifts into or of the sign bit wrap (two's complement), as the reference
    // code assumes, instead of being undefined: the optimiser can no longer drop or reorder that
    // arithmetic (UBSan, CI run 45581879065: 137 crates). cl.exe has no such option.
    if !b.get_compiler().is_like_msvc() {
        b.flag("-fwrapv");
    } else if b.get_compiler().is_like_clang_cl() {
        b.flag("/clang:-fwrapv");
    }
    b.cargo_metadata(false).compile(lib);
    let msvc = b.get_compiler().is_like_msvc();
    let pkg_dir = out.parent().expect("OUT_DIR has a parent");
    let tag = pkg_dir
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.rsplit('-').next())
        .unwrap_or("0");
    // One directory for every crate, next to the per-crate build dirs: build/<pkg>-<hash>/out
    // (classic layout) or build/<pkg>/<hash>/out (cargo build-dir layout used by nightly).
    let build_dir = out
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "build"))
        .expect("OUT_DIR is inside a `build` directory");
    let shared = build_dir.join("nextssl-c-libs");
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
    nextssl_cbuild::directive!("cargo:rustc-link-search=native={}", shared.display());
    nextssl_cbuild::directive!("cargo:rustc-link-lib=static={uniq}");
    nextssl_cbuild::directive!("cargo:rerun-if-env-changed=CC");
    nextssl_cbuild::directive!("cargo:rerun-if-env-changed=CFLAGS");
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
            nextssl_cbuild::directive!("cargo:rustc-link-lib={std_lib}");
        }
    }
}
// END SHARED LINK

/// The probe (pass 1) runs at -O0 only to list the globals the upstream defines; the set of external
/// definitions does not depend on the optimisation level. This parses the final optimised objects
/// and stops the build if any of them defines a global that was not renamed, so a symbol the probe
/// missed can never reach the link (where it could collide with another upstream).
fn check_prefixed(out: &std::path::Path) {
    let missed = missed_globals(out);
    assert!(
        missed.is_empty(),
        "globals defined by the optimised build but not renamed (the -O0 probe missed them): {missed:?}"
    );
}

/// The globals the final objects define that are not renamed.
fn missed_globals(out: &std::path::Path) -> BTreeSet<String> {
    fn walk(dir: &std::path::Path, acc: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).expect("read OUT_DIR").flatten() {
            let p = e.path();
            if p.is_dir() {
                let name = e.file_name();
                if name != "probe" && name != "probe_cpp" && name != "patched-upstream" {
                    walk(&p, acc);
                }
            } else if p.extension().is_some_and(|x| x == "o" || x == "obj")
                && !p.file_stem().is_some_and(|s| s == "flag_check")
            {
                acc.push(p);
            }
        }
    }
    let mut objs = Vec::new();
    walk(out, &mut objs);
    assert!(
        !objs.is_empty(),
        "no object files found under {}",
        out.display()
    );
    defined_symbols(&objs)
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

/// Outermost identifier of an MSVC-mangled name: the last scope component (`?f@C@ns@@..` gives `ns`), the name itself for a
/// free function or variable, the class for a constructor, destructor or vtable. `None` for names without a plain identifier.
fn msvc_outermost(n: &str) -> Option<&str> {
    // namespace std and NTL (library templates and inline functions) are never renamed. Only the name's own
    // scope chain (before the first `@@`, outermost scope last) decides: argument types may name std or NTL
    // classes (`?ffi_vec_add@@YAXAEAVGF2EX@nextssl__NTL@@...`), and such functions are the upstream's own and
    // must be renamed (2026-12-09: unrenamed free functions collided across the NTL crates, LNK2005).
    // Special names (`??`) and names in a template scope (`?$`) keep the whole-name check: their template
    // argument lists contain `@@` before the scope.
    let own = n.split("@@").next().unwrap_or(n);
    if n.starts_with("??") || own.contains("?$") {
        if n.contains("@std@@") || n.contains("@NTL@@") || n.contains("nextssl__NTL@@") {
            return None;
        }
    } else if own.ends_with("@std") || own.ends_with("@NTL") || own.ends_with("@nextssl__NTL") {
        return None;
    }
    let mut s = n.strip_prefix('?')?;
    if let Some(r) = s.strip_prefix('?') {
        // special names: `??0C@@`, `??_7C@@`; function templates `??$f@<args>@@scope@@<type>`
        if let Some(t) = r.strip_prefix('$') {
            let name = t.split('@').next()?;
            // the scope (if any) follows the argument list and is closed by its own `@@`
            let scope = t
                .find("@@")
                .map(|i| &t[i + 2..])
                .and_then(|rest| rest.find("@@").map(|j| &rest[..j]));
            s = match scope {
                Some(sc) if !sc.is_empty() => sc,
                _ => name,
            };
        } else if let Some(t) = r.strip_prefix('_') {
            s = t.get(1..)?;
        } else {
            s = r.get(1..)?;
        }
    }
    let mut last = None;
    for c in s.split('@') {
        if c.is_empty() {
            break;
        }
        if let Some(t) = c.find("?$").map(|p| &c[p + 2..]) {
            // class template: its name is the scope; what follows are template arguments
            last = Some(t);
            break;
        }
        last = Some(c);
    }
    let id = last?;
    (id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !id.as_bytes()[0].is_ascii_digit())
    .then_some(id)
}
