//! Builds the minimal OpenSSL subset as the static library `nextssl_ossl_min` (C only, no assembly).
//!
//! Inputs: `upstream/` = OpenSSL files copied verbatim (see upstream/ORIGIN.md), `glue/` = NextSSL routing code,
//! `include/` = NextSSL replacements for OpenSSL's generated public headers, `shadow/` = build-only stand-ins for
//! heavy internal headers. Dependent crates read `DEP_NEXTSSL_OSSL_MIN_INCLUDE`: a directory holding `openssl/*.h`
//! (our headers plus the verbatim public headers aes.h, sha.h, md5.h, des.h, mdc2.h, hmac.h, modes.h, ...).
//!
//! Nothing here depends on the target except what CARGO_CFG_TARGET_* / the compiler flavour decide: MSVC targets
//! use clang-cl (NEXTSSL_CLANG_CL) like every other C crate; wasm32 builds take the C headers from the wasi sysroot
//! and leave malloc/calloc/free/memcpy/strlen to the final link, exactly like the GMP crate.
use std::path::{Path, PathBuf};

const UPSTREAM_C: &[&str] = &[
    "crypto/aes/aes_core.c",
    "crypto/aes/aes_ecb.c",
    "crypto/aes/aes_cbc.c",
    "crypto/aes/aes_cfb.c",
    "crypto/aes/aes_ofb.c",
    "crypto/aes/aes_misc.c",
    "crypto/modes/cbc128.c",
    "crypto/modes/cfb128.c",
    "crypto/modes/ctr128.c",
    "crypto/modes/ofb128.c",
    "crypto/modes/gcm128.c",
    "crypto/modes/ccm128.c",
    "crypto/sha/sha1dgst.c",
    "crypto/sha/sha1_one.c",
    "crypto/sha/sha256.c",
    "crypto/sha/sha512.c",
    "crypto/sha/sha3.c",
    "crypto/sha/keccak1600.c",
    "crypto/md5/md5_dgst.c",
    "crypto/md5/md5_one.c",
    "crypto/des/ecb_enc.c",
    "crypto/des/set_key.c",
    "crypto/des/des_enc.c",
    "crypto/des/ecb3_enc.c",
    "crypto/des/cbc_enc.c",
    "crypto/des/xcbc_enc.c",
    "crypto/modes/xts128.c",
    "crypto/modes/xts128gb.c",
    "crypto/sm4/sm4.c",
    "crypto/mdc2/mdc2dgst.c",
    "crypto/hmac/hmac.c",
    "crypto/cpuid.c",
    "crypto/mem_clr.c",
];
const GLUE_C: &[&str] = &[
    "glue/ns_ossl_mem.c",
    "glue/ns_ossl_rand.c",
    "glue/ns_ossl_evp.c",
];
/// Verbatim OpenSSL public headers that consumers may include (copied next to ours into OUT_DIR/include/openssl).
const PUBLIC_VERBATIM: &[&str] = &[
    "aes.h",
    "sha.h",
    "md5.h",
    "des.h",
    "mdc2.h",
    "hmac.h",
    "modes.h",
    "e_os2.h",
    "macros.h",
    "opensslconf.h",
    "byteorder.h",
];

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
    panic!("nextssl-ossl-min needs clang-cl on MSVC targets (C99): install LLVM or set NEXTSSL_CLANG_CL to clang-cl.exe");
}

fn copy(from: &Path, to: &Path) {
    if let Some(d) = to.parent() {
        std::fs::create_dir_all(d).unwrap_or_else(|e| panic!("mkdir {}: {e}", d.display()));
    }
    std::fs::copy(from, to)
        .unwrap_or_else(|e| panic!("copy {} -> {}: {e}", from.display(), to.display()));
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let rel = |p: &str| manifest.join(p);

    // Exported include root: our headers + the verbatim public headers, one `openssl/` directory.
    let inc = out.join("include");
    let ours = rel("include/openssl");
    for e in std::fs::read_dir(&ours)
        .unwrap_or_else(|e| panic!("read {}: {e}", ours.display()))
        .flatten()
    {
        if e.path().extension().is_some_and(|x| x == "h") {
            copy(&e.path(), &inc.join("openssl").join(e.file_name()));
        }
    }
    for h in PUBLIC_VERBATIM {
        let to = inc.join("openssl").join(h);
        assert!(
            !to.exists() || !ours.join(h).exists(),
            "{h} exists both as ours and as upstream"
        );
        copy(&rel(&format!("upstream/include/openssl/{h}")), &to);
    }

    let mut b = cc::Build::new();
    if b.get_compiler().is_like_msvc() {
        b.compiler(clang_cl());
    }
    let msvc = b.get_compiler().is_like_msvc();
    if !msvc {
        // GCC 15 defaults to C23; pin the dialect the sources were written for.
        b.flag("-std=gnu17").flag("-fno-strict-aliasing");
    } else {
        b.flag("/clang:-fno-strict-aliasing");
    }
    b.warnings(false).opt_level(2);
    // The verbatim OpenSSL 4.0 SHA3_squeeze takes a fifth `next` argument; callers written for 1.1/3.x (qruov mgf.c) declare and call the
    // four-argument form. Rename the verbatim one and export the four-argument form from glue/ns_ossl_evp.c (next = 0, the old semantics).
    b.define("SHA3_squeeze", "ossl4_SHA3_squeeze");
    b.define("NEXTSSL_OSSL_MIN_BUILD", None);
    // our public headers first
    b.include(&inc);
    // Every external name gets the nextssl_ossl_ prefix (include/openssl/nextssl_ossl_rename.h, also reached through
    // configuration.h by consumers). Forced in front of every unit so no file can see an unrenamed name.
    let rename = inc.join("openssl").join("nextssl_ossl_rename.h");
    if msvc {
        b.flag(format!("/FI{}", rename.display()));
    } else {
        b.flag("-include").flag(rename.to_str().unwrap());
    }
    // build-only stand-ins (internal/cryptlib.h, crypto/cryptlib.h)
    b.include(rel("shadow"));
    // internal/, crypto/, arch/, remaining openssl/ headers
    b.include(rel("upstream/include"));
    // Two verbatim files defeat the rename macros, so they are compiled from a copy in OUT_DIR with only the
    // name changed (symbol-renaming patch; the code is unchanged):
    // - cpuid.c `#undef CRYPTO_memcmp` before defining it, which would export the plain name;
    // - md5_dgst.c `#ifndef md5_block_data_order` (upstream: "no asm alias") skips the C version once the
    //   name is a rename macro. Without MD5_ASM (never set here) the alias is never defined.
    let renamed: &[(&str, &str, &str, &[&str])] = &[
        (
            "crypto/cpuid.c",
            "int CRYPTO_memcmp(const void *in_a",
            "int nextssl_ossl_CRYPTO_memcmp(const void *in_a",
            &[],
        ),
        (
            "crypto/md5/md5_dgst.c",
            "#ifndef md5_block_data_order",
            "#ifndef MD5_ASM /* NextSSL: md5_block_data_order is a rename macro */",
            &["crypto/md5/md5_local.h"],
        ),
    ];
    for f in UPSTREAM_C {
        if let Some((_, from, to, beside)) = renamed.iter().find(|r| r.0 == *f) {
            let src = std::fs::read_to_string(rel(&format!("upstream/{f}")))
                .unwrap_or_else(|e| panic!("read {f}: {e}"));
            assert_eq!(
                src.matches(from).count(),
                1,
                "{f}: rename patch site `{from}` must occur exactly once"
            );
            let dst = out.join("renamed").join(f);
            std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
            std::fs::write(&dst, src.replacen(from, to, 1))
                .unwrap_or_else(|e| panic!("write {}: {e}", dst.display()));
            // headers the file includes by quoted relative path
            for h in *beside {
                copy(&rel(&format!("upstream/{h}")), &out.join("renamed").join(h));
            }
            b.file(dst);
        } else {
            b.file(rel(&format!("upstream/{f}")));
        }
    }
    for f in GLUE_C {
        b.file(rel(f));
    }
    b.compile("nextssl_ossl_min");

    println!("cargo:include={}", inc.display());
    println!("cargo:rerun-if-changed=upstream");
    println!("cargo:rerun-if-changed=glue");
    println!("cargo:rerun-if-changed=include");
    println!("cargo:rerun-if-changed=shadow");
    println!("cargo:rerun-if-changed=build.rs");
}
