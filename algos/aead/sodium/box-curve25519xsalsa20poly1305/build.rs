//! Generated wiring. Compiles the verbatim upstream sources in two passes: pass 1 finds every
//! global symbol the code defines (C++ free functions by their plain name), pass 2 force-includes a
//! header that renames each of them to `nextssl__box_curve25519xsalsa20poly1305__<name>` (no two upstreams can collide).
//! C and C++ sources are built separately (cc `.cpp(true)` only for the C++ set).
//! `NEXTSSL_C_SANITIZE=1` adds ASan/UBSan(trap).
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

const SOURCES: &[&str] = &[
    "upstream/src/libsodium/crypto_aead/aegis128l/aead_aegis128l.c",
    "upstream/src/libsodium/crypto_aead/aegis128l/aegis128l_soft.c",
    "upstream/src/libsodium/crypto_aead/aegis256/aead_aegis256.c",
    "upstream/src/libsodium/crypto_aead/aegis256/aegis256_soft.c",
    "upstream/src/libsodium/crypto_box/crypto_box.c",
    "upstream/src/libsodium/crypto_box/crypto_box_easy.c",
    "upstream/src/libsodium/crypto_box/curve25519xsalsa20poly1305/box_curve25519xsalsa20poly1305.c",
    "upstream/src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c",
    "upstream/src/libsodium/crypto_core/hsalsa20/ref2/core_hsalsa20_ref2.c",
    "upstream/src/libsodium/crypto_core/salsa/ref/core_salsa_ref.c",
    "upstream/src/libsodium/crypto_core/softaes/softaes.c",
    "upstream/src/libsodium/crypto_generichash/blake2b/ref/blake2b-compress-ref.c",
    "upstream/src/libsodium/crypto_generichash/blake2b/ref/blake2b-ref.c",
    "upstream/src/libsodium/crypto_generichash/blake2b/ref/generichash_blake2b.c",
    "upstream/src/libsodium/crypto_hash/sha512/cp/hash_sha512_cp.c",
    "upstream/src/libsodium/crypto_ipcrypt/crypto_ipcrypt.c",
    "upstream/src/libsodium/crypto_ipcrypt/ipcrypt_soft.c",
    "upstream/src/libsodium/crypto_onetimeauth/poly1305/donna/poly1305_donna.c",
    "upstream/src/libsodium/crypto_onetimeauth/poly1305/onetimeauth_poly1305.c",
    "upstream/src/libsodium/crypto_pwhash/argon2/argon2-core.c",
    "upstream/src/libsodium/crypto_pwhash/argon2/argon2-fill-block-ref.c",
    "upstream/src/libsodium/crypto_pwhash/argon2/blake2b-long.c",
    "upstream/src/libsodium/crypto_scalarmult/curve25519/ref10/x25519_ref10.c",
    "upstream/src/libsodium/crypto_scalarmult/curve25519/scalarmult_curve25519.c",
    "upstream/src/libsodium/crypto_secretbox/crypto_secretbox_easy.c",
    "upstream/src/libsodium/crypto_secretbox/xsalsa20poly1305/secretbox_xsalsa20poly1305.c",
    "upstream/src/libsodium/crypto_stream/chacha20/ref/chacha20_ref.c",
    "upstream/src/libsodium/crypto_stream/chacha20/stream_chacha20.c",
    "upstream/src/libsodium/crypto_stream/chacha20/dolbeau/chacha20_dolbeau-ssse3.c",
    "upstream/src/libsodium/crypto_stream/chacha20/dolbeau/chacha20_dolbeau-avx2.c",
    "upstream/src/libsodium/crypto_stream/chacha20/dolbeau/chacha20_dolbeau-avx512.c",
    "upstream/src/libsodium/crypto_stream/salsa20/ref/salsa20_ref.c",
    "upstream/src/libsodium/crypto_stream/salsa20/stream_salsa20.c",
    "upstream/src/libsodium/crypto_stream/salsa20/xmm6int/salsa20_xmm6int-sse2.c",
    "upstream/src/libsodium/crypto_stream/salsa20/xmm6int/salsa20_xmm6int-avx2.c",
    "upstream/src/libsodium/crypto_aead/aegis128l/aegis128l_aesni.c",
    "upstream/src/libsodium/crypto_aead/aegis128l/aegis128l_armcrypto.c",
    "upstream/src/libsodium/crypto_aead/aegis256/aegis256_aesni.c",
    "upstream/src/libsodium/crypto_aead/aegis256/aegis256_armcrypto.c",
    "upstream/src/libsodium/crypto_ipcrypt/ipcrypt_aesni.c",
    "upstream/src/libsodium/crypto_ipcrypt/ipcrypt_armcrypto.c",
    "upstream/src/libsodium/crypto_generichash/blake2b/ref/blake2b-compress-avx2.c",
    "upstream/src/libsodium/crypto_generichash/blake2b/ref/blake2b-compress-sse41.c",
    "upstream/src/libsodium/crypto_generichash/blake2b/ref/blake2b-compress-ssse3.c",
    "upstream/src/libsodium/crypto_pwhash/argon2/argon2-fill-block-avx2.c",
    "upstream/src/libsodium/crypto_pwhash/argon2/argon2-fill-block-avx512f.c",
    "upstream/src/libsodium/crypto_pwhash/argon2/argon2-fill-block-ssse3.c",
    "upstream/src/libsodium/crypto_pwhash/argon2/argon2-fill-block-neon.c",
    "upstream/src/libsodium/crypto_stream/salsa20/xmm6int/salsa20_xmm6int-avx512.c",
    "upstream/src/libsodium/crypto_stream/chacha20/dolbeau/chacha20_dolbeau-neon.c",
    "upstream/src/libsodium/crypto_stream/salsa20/xmm6int/salsa20_xmm6int-neon.c",
    "upstream/src/libsodium/crypto_stream/xsalsa20/stream_xsalsa20.c",
    "upstream/src/libsodium/crypto_verify/verify.c",
    "upstream/src/libsodium/sodium/core.c",
    "upstream/src/libsodium/sodium/runtime.c",
    "upstream/src/libsodium/sodium/utils.c",
    "shim.c",
];
const CPP_SOURCES: &[&str] = &[];
const INCLUDES: &[&str] = &[
    "upstream/src/libsodium/include",
    "upstream/src/libsodium/include/sodium",
];
const DEFINES: &[(&str, &str)] = &[("SODIUM_STATIC", "1"), ("CONFIGURED", "1")];
const PREFIX: &str = "nextssl__box_curve25519xsalsa20poly1305__";

fn base(cpp: bool) -> cc::Build {
    let mut b = cc::Build::new();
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
        (
            false,
            SOURCES.is_empty(),
            "probe",
            "nextssl_box_curve25519xsalsa20poly1305",
        ),
        (
            true,
            CPP_SOURCES.is_empty(),
            "probe_cpp",
            "nextssl_box_curve25519xsalsa20poly1305_cpp",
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
    // The final objects must define no global the -O0 probe missed (see check_prefixed).
    check_prefixed(&out);
    nextssl_cbuild::directive!("cargo:rerun-if-env-changed=NEXTSSL_C_SANITIZE");
    if std::path::Path::new("upstream").exists() {
        nextssl_cbuild::directive!("cargo:rerun-if-changed=upstream");
    }
    if std::path::Path::new("shim.c").exists() {
        nextssl_cbuild::directive!("cargo:rerun-if-changed=shim.c");
    }
    if std::path::Path::new("shim.cpp").exists() {
        nextssl_cbuild::directive!("cargo:rerun-if-changed=shim.cpp");
    }
    nextssl_cbuild::directive!("cargo:rerun-if-changed=build.rs");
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
    let missed = defined_symbols(&objs);
    assert!(
        missed.is_empty(),
        "globals defined by the optimised build but not renamed (the -O0 probe missed them): {missed:?}"
    );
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
