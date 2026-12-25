//! Tests of the generic C ABI: pointer and length handling (these run under Miri), tier policy,
//! all-or-nothing outputs, handles, and one round trip per major kind.
//!
//! C-backed algorithms are skipped under Miri (it cannot call foreign code); the pointer rules
//! are exercised with pure-Rust algorithms (sha256, crc32, base64, hmac, aes-256-gcm).

#![allow(unsafe_code)]

use crate::boundary::{NextsslIn, NextsslOut};
use crate::exports::*;
use crate::*;
use core::ffi::c_char;
use std::ffi::{CStr, CString};
use std::ptr::{null, null_mut};

fn cs(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn inp(b: &[u8]) -> NextsslIn {
    NextsslIn {
        ptr: b.as_ptr(),
        len: b.len(),
    }
}

fn outp(b: &mut [u8]) -> NextsslOut {
    NextsslOut {
        ptr: b.as_mut_ptr(),
        cap: b.len(),
        len: 0,
    }
}

/// Calls a one-output function with a growing buffer and returns (rc, bytes).
fn grow(mut f: impl FnMut(&mut NextsslOut) -> i32) -> (i32, Vec<u8>) {
    let mut buf = vec![0u8; 8];
    loop {
        let mut o = outp(&mut buf);
        let rc = f(&mut o);
        if rc == NEXTSSL_ERR_BAD_OUTPUT_LEN {
            buf = vec![0u8; o.len];
            continue;
        }
        buf.truncate(o.len);
        return (rc, buf);
    }
}

fn hash(root: bool, alg: &str, data: &[u8]) -> (i32, Vec<u8>) {
    let a = cs(alg);
    let d = inp(data);
    grow(|o| {
        // SAFETY: all pointers refer to live locals with matching lengths.
        unsafe {
            if root {
                nextssl_root_hash_with(a.as_ptr(), null(), &d, o)
            } else {
                nextssl_hash_with(a.as_ptr(), null(), &d, o)
            }
        }
    })
}

fn default_algorithm(role: &str) -> (i32, String) {
    let r = cs(role);
    // SAFETY: all pointers refer to live locals.
    let (rc, v) = grow(|o| unsafe { nextssl_default_algorithm(r.as_ptr(), o) });
    (rc, String::from_utf8(v).unwrap())
}

fn label(root: bool, alg: Option<&str>, params: Option<&str>, data: &[u8]) -> (i32, String) {
    let (a, p, d) = (alg.map(cs), params.map(cs), inp(data));
    let a = a.as_ref().map_or(null(), |s| s.as_ptr());
    let p = p.as_ref().map_or(null(), |s| s.as_ptr());
    let f = if root {
        nextssl_root_hash_label
    } else {
        nextssl_hash_label
    };
    // SAFETY: all pointers refer to live locals (null alg and params are allowed).
    let (rc, v) = grow(|o| unsafe { f(a, p, &d, o) });
    (rc, String::from_utf8(v).unwrap())
}

/// (return code, is_default)
fn check(root: bool, label: &str, data: &[u8]) -> (i32, u32) {
    let (l, d, mut same) = (inp(label.as_bytes()), inp(data), 7u32);
    let f = if root {
        nextssl_root_hash_label_verify
    } else {
        nextssl_hash_label_verify
    };
    // SAFETY: all pointers refer to live locals.
    (unsafe { f(&l, &d, &mut same) }, same)
}

#[test]
fn default_algorithms_are_usable() {
    for (role, kind) in [
        ("hash", "hash"),
        ("aead", "aead"),
        ("kem", "kem"),
        ("sign", "sign"),
        ("pwhash", "pwhash"),
    ] {
        let (rc, id) = default_algorithm(role);
        assert_eq!(rc, NEXTSSL_OK, "{role}");
        let a = nextssl_registry::lookup(&id).unwrap();
        assert_eq!(a.kind.as_str(), kind);
        assert!(nextssl_registry::allowed(
            a.tier,
            nextssl_registry::Policy::Safe
        ));
    }
    assert_eq!(default_algorithm("mac").0, NEXTSSL_ERR_INVALID_INPUT);
    assert_eq!(default_algorithm("").0, NEXTSSL_ERR_INVALID_INPUT);
}

#[test]
fn hash_label_names_its_algorithm() {
    // FIPS 180-4 example "abc"
    let want = "nxh1:sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let (rc, l) = label(false, Some("SHA256"), None, b"abc");
    assert_eq!((rc, l.as_str()), (NEXTSSL_OK, want));
    // matches, but is not the default algorithm
    assert_eq!(check(false, &l, b"abc"), (NEXTSSL_OK, 0));
    assert_eq!(
        check(false, &l, b"abd"),
        (NEXTSSL_ERR_AUTHENTICATION_FAILED, 0)
    );
    // malformed labels are errors, never a weaker match
    for bad in [
        "",
        "nxh1",
        "nxh1:sha256",
        "nxh1:sha256:",
        "nxh1:sha256:ba78",
        &want.replace("nxh1", "nxh2"),
        &want.replace("ba7816bf", "BA7816BF"),
        &format!("{want}:"),
        &format!("{want}0"),
        &format!(" {want}"),
        &format!("{want}\n"),
    ] {
        assert_eq!(
            check(false, bad, b"abc"),
            (NEXTSSL_ERR_INVALID_INPUT, 0),
            "{bad:?}"
        );
    }
    let extra = format!("{want}:x=1");
    assert_eq!(check(false, &extra, b"abc").0, NEXTSSL_ERR_PARAM_UNKNOWN);
    let unknown = want.replace("sha256", "nope");
    assert_eq!(
        check(false, &unknown, b"abc").0,
        NEXTSSL_ERR_UNKNOWN_ALGORITHM
    );
    let kind = want.replace("sha256", "aes-256-gcm");
    assert_eq!(check(false, &kind, b"abc").0, NEXTSSL_ERR_WRONG_KIND);
    let (l, d) = (inp(want.as_bytes()), inp(b"abc"));
    // SAFETY: a null flag pointer is rejected before any other argument is read.
    let rc = unsafe { nextssl_hash_label_verify(&l, &d, null_mut()) };
    assert_eq!(rc, NEXTSSL_ERR_NULL_POINTER);
}

#[test]
#[cfg_attr(miri, ignore = "the default and the parameterised hashes are C code")]
fn hash_label_default_and_parameters() {
    let (_, id) = default_algorithm("hash");
    for alg in [None, Some("")] {
        let (rc, l) = label(false, alg, None, b"abc");
        assert_eq!(rc, NEXTSSL_OK);
        let hex: String = hash(false, &id, b"abc")
            .1
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(l, format!("nxh1:{id}:{hex}"));
        assert_eq!(check(false, &l, b"abc"), (NEXTSSL_OK, 1));
    }
    // every parameter is written, defaults included, and a changed one no longer matches
    let (rc, l) = label(false, Some("blake2s"), Some("out_len=16"), b"abc");
    assert_eq!(rc, NEXTSSL_OK);
    assert!(l.ends_with(":out_len=16"), "{l}");
    assert_eq!(check(false, &l, b"abc"), (NEXTSSL_OK, 0));
    let (_, l) = label(false, Some("blake2s"), None, b"abc");
    assert!(l.ends_with(":out_len=32"), "{l}");
    assert_eq!(
        check(false, &l.replace("=32", "=16"), b"abc").0,
        NEXTSSL_ERR_INVALID_INPUT
    );
    // a key would be printed in the label
    let keyed = label(false, Some("blake2b-512"), Some("key=00"), b"abc");
    assert_eq!(keyed, (NEXTSSL_ERR_UNSUPPORTED, String::new()));
}

#[test]
#[cfg(feature = "full")]
#[cfg_attr(miri, ignore = "md5 may be C code")]
fn hash_label_of_a_broken_algorithm_needs_root() {
    assert_eq!(
        label(false, Some("md5"), None, b"abc").0,
        NEXTSSL_ERR_TIER_NOT_ALLOWED
    );
    let (rc, l) = label(true, Some("md5"), None, b"abc");
    assert_eq!(rc, NEXTSSL_OK);
    // RFC 1321 example "abc"
    assert_eq!(l, "nxh1:md5:900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(check(false, &l, b"abc").0, NEXTSSL_ERR_TIER_NOT_ALLOWED);
    assert_eq!(check(true, &l, b"abc"), (NEXTSSL_OK, 0));
}

#[test]
fn hash_known_answer_and_buffer_rules() {
    let (rc, d) = hash(false, "sha256", b"abc");
    assert_eq!(rc, NEXTSSL_OK);
    assert_eq!(
        d,
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );
    // too small: explicit error, required size reported, nothing written
    let (a, data) = (cs("sha256"), inp(b"abc"));
    let mut small = [0xEEu8; 31];
    let mut o = outp(&mut small);
    // SAFETY: pointers refer to live locals.
    let rc = unsafe { nextssl_hash_with(a.as_ptr(), null(), &data, &mut o) };
    assert_eq!((rc, o.len), (NEXTSSL_ERR_BAD_OUTPUT_LEN, 32));
    assert!(small.iter().all(|&b| b == 0xEE));
    // exactly big enough
    let mut exact = [0u8; 32];
    let mut o = outp(&mut exact);
    // SAFETY: as above.
    let rc = unsafe { nextssl_hash_with(a.as_ptr(), null(), &data, &mut o) };
    assert_eq!((rc, o.len), (NEXTSSL_OK, 32));
    // zero capacity with a null buffer is the "ask for the size" call
    let mut o = NextsslOut {
        ptr: null_mut(),
        cap: 0,
        len: 99,
    };
    // SAFETY: as above.
    let rc = unsafe { nextssl_hash_with(a.as_ptr(), null(), &data, &mut o) };
    assert_eq!((rc, o.len), (NEXTSSL_ERR_BAD_OUTPUT_LEN, 32));
}

#[test]
fn null_and_bad_pointers_are_rejected() {
    let (a, data) = (cs("sha256"), inp(b"abc"));
    let mut buf = [0u8; 32];
    let mut o = outp(&mut buf);
    // SAFETY (all calls): null pointers are detected before any dereference.
    unsafe {
        assert_eq!(
            nextssl_hash_with(null(), null(), &data, &mut o),
            NEXTSSL_ERR_NULL_POINTER
        );
        assert_eq!(
            nextssl_hash_with(a.as_ptr(), null(), null(), &mut o),
            NEXTSSL_ERR_NULL_POINTER
        );
        assert_eq!(
            nextssl_hash_with(a.as_ptr(), null(), &data, null_mut()),
            NEXTSSL_ERR_NULL_POINTER
        );
    }
    // input struct with len > 0 and a null pointer
    let bad_in = NextsslIn {
        ptr: null(),
        len: 4,
    };
    // SAFETY: the struct is live; its null data pointer is rejected.
    assert_eq!(
        unsafe { nextssl_hash_with(a.as_ptr(), null(), &bad_in, &mut o) },
        NEXTSSL_ERR_NULL_POINTER
    );
    // empty input with a null pointer is fine
    let empty = NextsslIn {
        ptr: null(),
        len: 0,
    };
    // SAFETY: len 0 never reads the pointer.
    assert_eq!(
        unsafe { nextssl_hash_with(a.as_ptr(), null(), &empty, &mut o) },
        NEXTSSL_OK
    );
    // output with cap > 0 and a null pointer
    let mut bad_out = NextsslOut {
        ptr: null_mut(),
        cap: 32,
        len: 0,
    };
    // SAFETY: the struct is live; its null buffer is rejected.
    assert_eq!(
        unsafe { nextssl_hash_with(a.as_ptr(), null(), &data, &mut bad_out) },
        NEXTSSL_ERR_NULL_POINTER
    );
    // an input length no allocation can have
    let huge = NextsslIn {
        ptr: buf.as_ptr(),
        len: usize::MAX,
    };
    // SAFETY: the length is rejected before the slice is formed.
    assert_eq!(
        unsafe { nextssl_hash_with(a.as_ptr(), null(), &huge, &mut o) },
        NEXTSSL_ERR_INVALID_LENGTH
    );
    // non-UTF-8 algorithm name
    let bad_name = [0xffu8, 0xfe, 0];
    // SAFETY: NUL-terminated local.
    assert_eq!(
        unsafe { nextssl_hash_with(bad_name.as_ptr().cast(), null(), &data, &mut o) },
        NEXTSSL_ERR_INVALID_INPUT
    );
}

#[test]
fn tier_policy_is_enforced_without_fallback() {
    // md5 is legacy: safe entry refuses it, root entry runs it.
    let (rc, d) = hash(false, "md5", b"abc");
    assert_eq!((rc, d.len()), (NEXTSSL_ERR_TIER_NOT_ALLOWED, 0));
    let (rc, d) = hash(true, "md5", b"abc");
    assert_eq!((rc, d.len()), (NEXTSSL_OK, 16));
    assert_eq!(hash(false, "nope", b"").0, NEXTSSL_ERR_UNKNOWN_ALGORITHM);
    // a kem name through the hash entry is the wrong kind
    assert_eq!(hash(false, "ml-kem-768", b"").0, NEXTSSL_ERR_WRONG_KIND);
}

#[test]
fn params_are_parsed_against_the_schema() {
    let a = cs("hmac");
    let key = [7u8; 32];
    let (k, d) = (inp(&key), inp(b"m"));
    let tag = |params: Option<&str>| {
        let p = params.map(cs);
        grow(|o| {
            // SAFETY: all pointers refer to live locals.
            unsafe {
                nextssl_mac(
                    a.as_ptr(),
                    p.as_ref().map_or(null(), |p| p.as_ptr()),
                    &k,
                    &d,
                    0,
                    o,
                )
            }
        })
    };
    assert_eq!(tag(None).1.len(), 32);
    assert_eq!(tag(Some("hash=sha512")).1.len(), 64);
    assert_eq!(tag(Some("hash=md5")).0, NEXTSSL_ERR_PARAM_RANGE);
    assert_eq!(tag(Some("bogus=1")).0, NEXTSSL_ERR_PARAM_UNKNOWN);
    assert_eq!(tag(Some("hash")).0, NEXTSSL_ERR_INVALID_INPUT);
    assert_eq!(
        tag(Some("hash=sha256;hash=sha256")).0,
        NEXTSSL_ERR_INVALID_INPUT
    );
}

#[test]
fn mac_verify_and_key_lengths() {
    let a = cs("hmac");
    let key = [7u8; 32];
    let (k, d) = (inp(&key), inp(b"message"));
    let (rc, tag) = grow(|o| {
        // SAFETY: all pointers refer to live locals.
        unsafe { nextssl_mac(a.as_ptr(), null(), &k, &d, 0, o) }
    });
    assert_eq!(rc, NEXTSSL_OK);
    let t = inp(&tag);
    // SAFETY: as above.
    let ok = unsafe { nextssl_mac_verify(a.as_ptr(), null(), &k, &d, &t) };
    assert_eq!(ok, NEXTSSL_OK);
    let mut bad = tag.clone();
    bad[0] ^= 1;
    let bt = inp(&bad);
    // SAFETY: as above.
    let rc = unsafe { nextssl_mac_verify(a.as_ptr(), null(), &k, &d, &bt) };
    assert_eq!(rc, NEXTSSL_ERR_AUTHENTICATION_FAILED);
    // a tag length the MAC does not declare is an error, never a truncation
    let (rc, _) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_mac(a.as_ptr(), null(), &k, &d, 100, o) }
    });
    assert_ne!(rc, NEXTSSL_OK);
}

#[test]
fn aeadnsec_round_trip_tamper_and_tier() {
    let a = cs("icepole128v1");
    let info = nextssl_registry::all()
        .iter()
        .find(|x| x.id == "icepole128v1")
        .unwrap();
    let mut nl = 0usize;
    // SAFETY: all pointers refer to live locals.
    assert_eq!(
        unsafe { nextssl_root_aeadnsec_nsec_len(a.as_ptr(), null(), &mut nl) },
        NEXTSSL_OK
    );
    let key = vec![3u8; info.sizes.key.unwrap().min()];
    let npub = vec![4u8; info.sizes.nonce.unwrap().min()];
    let nsec: Vec<u8> = (0..nl as u8).collect();
    let (k, n, s, ad, p) = (
        inp(&key),
        inp(&npub),
        inp(&nsec),
        inp(b"aad"),
        inp(b"secret"),
    );
    // The safe API refuses a candidate-tier algorithm; root reaches it.
    let (rc, _) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_aeadnsec_seal(a.as_ptr(), null(), &k, &n, &s, &ad, &p, o) }
    });
    assert_eq!(rc, NEXTSSL_ERR_TIER_NOT_ALLOWED);
    if cfg!(miri) {
        return; // icepole is C: Miri cannot call foreign functions (CI run 48613292059)
    }
    let (rc, ct) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_root_aeadnsec_seal(a.as_ptr(), null(), &k, &n, &s, &ad, &p, o) }
    });
    assert_eq!(rc, NEXTSSL_OK);
    let open = |ct: &[u8]| {
        let c = inp(ct);
        let (mut pt, mut ns) = (vec![0u8; ct.len()], vec![0u8; nl.max(1)]);
        let (mut po, mut no) = (outp(&mut pt), outp(&mut ns));
        // SAFETY: as above.
        let rc = unsafe {
            nextssl_root_aeadnsec_open(a.as_ptr(), null(), &k, &n, &ad, &c, &mut po, &mut no)
        };
        (rc, pt[..po.len].to_vec(), ns[..no.len].to_vec())
    };
    assert_eq!(open(&ct), (NEXTSSL_OK, b"secret".to_vec(), nsec.clone()));
    let mut bad = ct.clone();
    bad[0] ^= 1;
    assert_eq!(open(&bad).0, NEXTSSL_ERR_AUTHENTICATION_FAILED);
    let wrong_nsec = inp(&[0u8; 200]);
    let (rc, _) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_root_aeadnsec_seal(a.as_ptr(), null(), &k, &n, &wrong_nsec, &ad, &p, o) }
    });
    assert_ne!(rc, NEXTSSL_OK, "nsec length is never ignored");
}

#[test]
fn aead_round_trip_and_tamper() {
    let a = cs("aes-256-gcm");
    let (key, nonce, aad, pt) = (
        [1u8; 32],
        [2u8; 12],
        b"aad".as_slice(),
        b"secret".as_slice(),
    );
    let (k, n, ad, p) = (inp(&key), inp(&nonce), inp(aad), inp(pt));
    let (rc, ct) = grow(|o| {
        // SAFETY: all pointers refer to live locals.
        unsafe { nextssl_aead_seal(a.as_ptr(), null(), &k, &n, &ad, &p, o) }
    });
    assert_eq!((rc, ct.len()), (NEXTSSL_OK, pt.len() + 16));
    let open = |ct: &[u8], key: &[u8]| {
        let (c, kk) = (inp(ct), inp(key));
        grow(|o| {
            // SAFETY: as above.
            unsafe { nextssl_aead_open(a.as_ptr(), null(), &kk, &n, &ad, &c, o) }
        })
    };
    assert_eq!(open(&ct, &key), (NEXTSSL_OK, pt.to_vec()));
    let mut bad = ct.clone();
    bad[0] ^= 1;
    assert_eq!(open(&bad, &key).0, NEXTSSL_ERR_AUTHENTICATION_FAILED);
    assert_ne!(
        open(&ct, &key[..16]).0,
        NEXTSSL_OK,
        "key length is never ignored"
    );
}

#[test]
fn multi_output_is_all_or_nothing() {
    if cfg!(miri) {
        return; // ml-kem is too slow under the interpreter
    }
    let a = cs("ml-kem-768");
    let mut pk = vec![0xAAu8; 1184];
    let mut sk = vec![0xAAu8; 10]; // too small on purpose
    let (mut po, mut so) = (outp(&mut pk), outp(&mut sk));
    // SAFETY: pointers refer to live locals.
    let rc = unsafe { nextssl_kem_keygen(a.as_ptr(), null(), &mut po, &mut so) };
    assert_eq!(rc, NEXTSSL_ERR_BAD_OUTPUT_LEN);
    assert_eq!((po.len, so.len), (1184, 2400));
    assert!(pk.iter().all(|&b| b == 0xAA), "no partial write");
    // a full round trip
    let mut pk = vec![0u8; 1184];
    let mut sk = vec![0u8; 2400];
    let (mut po, mut so) = (outp(&mut pk), outp(&mut sk));
    // SAFETY: as above.
    assert_eq!(
        unsafe { nextssl_kem_keygen(a.as_ptr(), null(), &mut po, &mut so) },
        NEXTSSL_OK
    );
    let (pki, ski) = (inp(&pk), inp(&sk));
    let (mut ct, mut ss1, mut ss2) = (vec![0u8; 1088], vec![0u8; 32], vec![0u8; 32]);
    let (mut co, mut s1o, mut s2o) = (outp(&mut ct), outp(&mut ss1), outp(&mut ss2));
    // SAFETY: as above.
    assert_eq!(
        unsafe { nextssl_kem_encaps(a.as_ptr(), null(), &pki, &mut co, &mut s1o) },
        NEXTSSL_OK
    );
    let cti = inp(&ct);
    // SAFETY: as above.
    assert_eq!(
        unsafe { nextssl_kem_decaps(a.as_ptr(), null(), &ski, &cti, &mut s2o) },
        NEXTSSL_OK
    );
    assert_eq!(ss1, ss2);
    assert_ne!(ss1, vec![0u8; 32]);
}

#[test]
fn sign_and_verify_detached() {
    if cfg!(miri) {
        return;
    }
    let a = cs("ed25519");
    let (mut pk, mut sk) = (vec![0u8; 32], vec![0u8; 32]);
    let (mut po, mut so) = (outp(&mut pk), outp(&mut sk));
    // SAFETY: pointers refer to live locals.
    assert_eq!(
        unsafe { nextssl_sign_keygen(a.as_ptr(), null(), &mut po, &mut so) },
        NEXTSSL_OK
    );
    let (msg, ctx, ski, pki) = (b"hello".as_slice(), b"".as_slice(), inp(&sk), inp(&pk));
    let (m, c) = (inp(msg), inp(ctx));
    let (rc, sig) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_sign_detached(a.as_ptr(), null(), &ski, &m, &c, o) }
    });
    assert_eq!((rc, sig.len()), (NEXTSSL_OK, 64));
    let sg = inp(&sig);
    // SAFETY: as above.
    assert_eq!(
        unsafe { nextssl_verify_detached(a.as_ptr(), null(), &pki, &m, &c, &sg) },
        NEXTSSL_OK
    );
    let other = inp(b"hellp");
    // SAFETY: as above.
    assert_eq!(
        unsafe { nextssl_verify_detached(a.as_ptr(), null(), &pki, &other, &c, &sg) },
        NEXTSSL_ERR_AUTHENTICATION_FAILED
    );
}

/// A prepared key signs exactly like the one-shot call (EdDSA is deterministic), keeps working
/// across calls, rejects a wrong key length at once, and is released once.
#[test]
fn signer_matches_sign_detached() {
    if cfg!(miri) {
        return;
    }
    for (alg, pk_len, sig_len, ctx) in [
        ("ed25519", 32, 64, b"".as_slice()),
        ("ed448", 57, 114, b"ctx".as_slice()),
    ] {
        let a = cs(alg);
        let (mut pk, mut sk) = (vec![0u8; pk_len], vec![0u8; pk_len]);
        let (mut po, mut so) = (outp(&mut pk), outp(&mut sk));
        // SAFETY: pointers refer to live locals.
        assert_eq!(
            unsafe { nextssl_sign_keygen(a.as_ptr(), null(), &mut po, &mut so) },
            NEXTSSL_OK
        );
        let (ski, pki, c) = (inp(&sk), inp(&pk), inp(ctx));
        let mut h = 0u64;
        // SAFETY: as above.
        assert_eq!(
            unsafe { nextssl_signer_new(a.as_ptr(), null(), &ski, &mut h) },
            NEXTSSL_OK
        );
        assert_ne!(h, 0);
        for msg in [b"".as_slice(), b"hello", &[7u8; 1000]] {
            let m = inp(msg);
            let (rc, one) = grow(|o| {
                // SAFETY: as above.
                unsafe { nextssl_sign_detached(a.as_ptr(), null(), &ski, &m, &c, o) }
            });
            assert_eq!((rc, one.len()), (NEXTSSL_OK, sig_len), "{alg}");
            let (rc, prep) = grow(|o| {
                // SAFETY: as above; `h` is a live handle.
                unsafe { nextssl_signer_sign(h, &m, &c, o) }
            });
            assert_eq!(rc, NEXTSSL_OK, "{alg}");
            assert_eq!(prep, one, "{alg}: prepared and one-shot signatures differ");
            let sg = inp(&prep);
            // SAFETY: as above.
            assert_eq!(
                unsafe { nextssl_verify_detached(a.as_ptr(), null(), &pki, &m, &c, &sg) },
                NEXTSSL_OK
            );
        }
        // SAFETY: takes a handle value only.
        assert_eq!(unsafe { nextssl_signer_free(h) }, NEXTSSL_OK);
        // SAFETY: as above.
        assert_eq!(unsafe { nextssl_signer_free(h) }, NEXTSSL_ERR_BAD_HANDLE);
        let short = inp(&sk[..pk_len - 1]);
        let mut h2 = 7u64;
        // SAFETY: as above.
        let rc = unsafe { nextssl_signer_new(a.as_ptr(), null(), &short, &mut h2) };
        assert_ne!(rc, NEXTSSL_OK, "{alg}: short key accepted");
        assert_eq!(h2, 0);
    }
}

#[test]
fn encode_with_params_and_checksum() {
    let (a, d) = (cs("base64"), inp(b"f"));
    let (rc, e) = grow(|o| {
        // SAFETY: all pointers refer to live locals.
        unsafe { nextssl_encode_with(a.as_ptr(), null(), &d, o) }
    });
    assert_eq!((rc, e.as_slice()), (NEXTSSL_OK, b"Zg==".as_slice()));
    let ei = inp(&e);
    let (rc, back) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_decode_with(a.as_ptr(), null(), &ei, o) }
    });
    assert_eq!((rc, back.as_slice()), (NEXTSSL_OK, b"f".as_slice()));
    let bad = inp(b"Zg");
    let (rc, _) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_decode_with(a.as_ptr(), null(), &bad, o) }
    });
    assert_eq!(rc, NEXTSSL_ERR_INVALID_INPUT);
    let (c, data) = (cs("crc32"), inp(b"123456789"));
    let (rc, crc) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_checksum(c.as_ptr(), null(), &data, o) }
    });
    assert_eq!((rc, crc), (NEXTSSL_OK, vec![0xcb, 0xf4, 0x39, 0x26]));
}

#[test]
fn drbg_handles_are_validated() {
    if cfg!(miri) {
        return;
    }
    let a = cs("hmac-drbg-sha256");
    let (ent, non, pers) = ([5u8; 48], [6u8; 16], b"".as_slice());
    let (e, n, p) = (inp(&ent), inp(&non), inp(pers));
    let mut h = 0u64;
    // SAFETY: pointers refer to live locals.
    assert_eq!(
        unsafe { nextssl_drbg_new(a.as_ptr(), null(), &e, &n, &p, &mut h) },
        NEXTSSL_OK
    );
    assert_ne!(h, 0);
    let add = inp(b"");
    let gen = |h: u64, want: usize| {
        grow(|o| {
            // SAFETY: as above.
            unsafe { nextssl_drbg_generate(h, &add, want, o) }
        })
    };
    let (rc, one) = gen(h, 32);
    assert_eq!((rc, one.len()), (NEXTSSL_OK, 32));
    let (_, two) = gen(h, 32);
    assert_ne!(one, two);
    assert_eq!(gen(h, 0).0, NEXTSSL_ERR_INVALID_LENGTH);
    // SAFETY: handle calls take no pointers beyond the ones passed.
    unsafe {
        assert_eq!(nextssl_drbg_free(h), NEXTSSL_OK);
        assert_eq!(nextssl_drbg_free(h), NEXTSSL_ERR_BAD_HANDLE);
        assert_eq!(nextssl_drbg_free(0), NEXTSSL_ERR_BAD_HANDLE);
        assert_eq!(nextssl_drbg_free(u64::MAX), NEXTSSL_ERR_BAD_HANDLE);
    }
    assert_eq!(gen(h, 8).0, NEXTSSL_ERR_BAD_HANDLE);
    // a short entropy input is an error and creates no handle
    let short = inp(&ent[..8]);
    let mut h2 = 77u64;
    // SAFETY: as above.
    let rc = unsafe { nextssl_drbg_new(a.as_ptr(), null(), &short, &n, &p, &mut h2) };
    assert_ne!(rc, NEXTSSL_OK);
    assert_eq!(h2, 0);
}

#[test]
fn rng_and_pake_sessions() {
    if cfg!(miri) {
        return;
    }
    let (a, os) = (cs("os-entropy"), cs("os-entropy"));
    let (rc, r1) = grow(|o| {
        // SAFETY: pointers refer to live locals.
        unsafe { nextssl_rng_fill(a.as_ptr(), null(), 32, o) }
    });
    assert_eq!((rc, r1.len()), (NEXTSSL_OK, 32));
    let (_, r2) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_rng_fill(os.as_ptr(), null(), 32, o) }
    });
    assert_ne!(r1, r2);
    // PAKE exists only as nextssl_root_*; two parties agree.
    let alg = cs("spake2-ed25519");
    let (pw, ctx) = (inp(b"hunter2"), inp(b"nextssl-test"));
    let start = |role: u32| {
        let mut h = 0u64;
        let mut buf = vec![0u8; 4096];
        let mut o = outp(&mut buf);
        // SAFETY: as above.
        let rc = unsafe {
            nextssl_root_pake_start(alg.as_ptr(), null(), role, &pw, &ctx, &mut h, &mut o)
        };
        assert_eq!(rc, NEXTSSL_OK);
        buf.truncate(o.len);
        (h, buf)
    };
    let (ha, ma) = start(0);
    let (hb, mb) = start(1);
    let step = |h: u64, m: &[u8]| {
        let mi = inp(m);
        let (mut mo, mut ss) = (vec![0u8; 4096], vec![0u8; 4096]);
        let (mut moo, mut sso) = (outp(&mut mo), outp(&mut ss));
        let mut done = 9u32;
        // SAFETY: as above.
        let rc = unsafe { nextssl_root_pake_step(h, &mi, &mut moo, &mut sso, &mut done) };
        assert_eq!(rc, NEXTSSL_OK);
        mo.truncate(moo.len);
        ss.truncate(sso.len);
        (done, mo, ss)
    };
    let (da, _, ssa) = step(ha, &mb);
    let (db, _, ssb) = step(hb, &ma);
    assert_eq!((da, db), (1, 1));
    assert_eq!(ssa, ssb);
    assert_eq!(ssa.len(), 32);
    // the session closed itself; stepping again is a stale handle
    let mi = inp(b"");
    let (mut mo, mut ss) = (vec![0u8; 64], vec![0u8; 64]);
    let (mut moo, mut sso) = (outp(&mut mo), outp(&mut ss));
    let mut done = 0u32;
    // SAFETY: as above.
    let rc = unsafe { nextssl_root_pake_step(ha, &mi, &mut moo, &mut sso, &mut done) };
    assert_eq!(rc, NEXTSSL_ERR_BAD_HANDLE);
    // safe policy never reaches a root-only kind, whatever the entry
    let (mut pk, mut sk) = (vec![0u8; 8192], vec![0u8; 8192]);
    let (mut po, mut so) = (outp(&mut pk), outp(&mut sk));
    // SAFETY: as above.
    let rc = unsafe { nextssl_kem_keygen(alg.as_ptr(), null(), &mut po, &mut so) };
    assert_eq!(rc, NEXTSSL_ERR_WRONG_KIND);
}

// Catching a panic at the ABI boundary needs unwinding; with panic = "abort" (the wasm32 targets) a
// panic ends the process instead, so there is nothing to catch and this test cannot run there.
#[cfg(panic = "unwind")]
#[test]
fn panics_do_not_cross_the_abi() {
    let mut buf = [0u8; 4];
    let mut o = outp(&mut buf);
    let outs = [&mut o as *mut NextsslOut];
    // SAFETY: `o` is a live NextsslOut over a live buffer.
    let rc = unsafe { crate::boundary::run(&outs, || panic!("boom")) };
    assert_eq!((rc, o.len), (NEXTSSL_ERR_PANIC, 0));
    let rc = crate::boundary::run_unit(|| panic!("boom"));
    assert_eq!(rc, NEXTSSL_ERR_PANIC);
}

#[test]
fn discovery_json_and_messages() {
    // The full 386-entry listing is far too slow for Miri; the kind-filtered listing below
    // exercises the same code and pointer handling.
    if !cfg!(miri) {
        let mut buf = vec![0u8; 1];
        let mut o = outp(&mut buf);
        // SAFETY: pointers refer to live locals; a null kind means all kinds.
        let rc = unsafe { nextssl_algorithms_json(null(), &mut o) };
        assert_eq!(rc, NEXTSSL_ERR_BAD_OUTPUT_LEN);
        let mut big = vec![0u8; o.len];
        let mut o2 = outp(&mut big);
        // SAFETY: as above.
        assert_eq!(
            unsafe { nextssl_algorithms_json(null(), &mut o2) },
            NEXTSSL_OK
        );
        let text = std::str::from_utf8(&big).unwrap();
        assert!(text.contains("\"id\":\"sha256\"") && text.contains("\"abi_version\":1"));
    }
    let k = cs("kem");
    let (rc, kems) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_algorithms_json(k.as_ptr(), o) }
    });
    assert_eq!(rc, NEXTSSL_OK);
    assert!(!String::from_utf8(kems).unwrap().contains("\"sha256\""));
    let bad = cs("nope");
    let (rc, _) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_algorithms_json(bad.as_ptr(), o) }
    });
    assert_eq!(rc, NEXTSSL_ERR_INVALID_INPUT);
    let sha = cs("sha256");
    let (rc, info) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_algorithm_info_json(sha.as_ptr(), o) }
    });
    assert_eq!(rc, NEXTSSL_OK);
    assert!(String::from_utf8(info)
        .unwrap()
        .contains("\"safe_api\":true"));
    for code in [0, 1, 3, 10, 14, 100, 101, 102, 9999] {
        let m = nextssl_error_message(code);
        assert!(!m.is_null());
        // SAFETY: the message table returns NUL-terminated static strings.
        let s = unsafe { CStr::from_ptr(m as *const c_char) }
            .to_str()
            .unwrap();
        assert!(!s.is_empty());
    }
    assert_eq!(nextssl_abi_version(), 1);
}

#[test]
fn buffers_alloc_and_free() {
    assert!(nextssl_buf_alloc(0).is_null());
    assert!(nextssl_buf_alloc(usize::MAX).is_null());
    let p = nextssl_buf_alloc(64);
    assert!(!p.is_null());
    // SAFETY: `p` is a live 64-byte zeroed allocation from nextssl_buf_alloc.
    unsafe {
        assert_eq!(*p.add(63), 0);
        *p.add(63) = 9;
        nextssl_buf_free(p, 64);
        nextssl_buf_free(null_mut(), 64);
    }
}

#[test]
fn packed_lists_are_strict() {
    let packed = ops::pack(&[b"ab", b"", b"cde"]).unwrap();
    assert_eq!(ops::unpack(&packed).unwrap(), vec![&b"ab"[..], b"", b"cde"]);
    assert!(ops::unpack(&packed[..packed.len() - 1]).is_err());
    assert!(ops::unpack(&[1, 0]).is_err());
    assert!(ops::unpack(&[9, 0, 0, 0, 1]).is_err());
    assert!(ops::unpack(&[]).unwrap().is_empty());
}

#[test]
fn every_registered_algorithm_has_info() {
    if cfg!(miri) {
        return; // 386 JSON renderings: too slow for the interpreter
    }
    // Discovery covers the whole registry; the operation sweep lives in abi_sweep.rs.
    for a in nextssl_registry::all() {
        let c = cs(a.id);
        let info = grow(|o| {
            // SAFETY: pointers refer to live locals.
            unsafe { nextssl_algorithm_info_json(c.as_ptr(), o) }
        });
        assert_eq!(info.0, NEXTSSL_OK, "{}", a.id);
    }
    assert!(handles::live() < handles::NEXTSSL_MAX_HANDLES);
}

#[test]
fn threshold_split_and_combine_through_packed_lists() {
    if cfg!(miri) {
        return;
    }
    let a = cs("shamir");
    let secret = inp(b"split me three ways");
    let (rc, packed) = grow(|o| {
        // SAFETY: pointers refer to live locals.
        unsafe { nextssl_root_threshold_split(a.as_ptr(), null(), &secret, 3, 5, o) }
    });
    assert_eq!(rc, NEXTSSL_OK);
    let shares = ops::unpack(&packed).unwrap();
    assert_eq!(shares.len(), 5);
    let three = ops::pack(&shares[1..4]).unwrap();
    let ti = inp(&three);
    let (rc, back) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_root_threshold_combine(a.as_ptr(), null(), &ti, o) }
    });
    assert_eq!(
        (rc, back.as_slice()),
        (NEXTSSL_OK, b"split me three ways".as_slice())
    );
    // t > n is an explicit error, and the safe policy has no entry for this kind at all
    let (rc, _) = grow(|o| {
        // SAFETY: as above.
        unsafe { nextssl_root_threshold_split(a.as_ptr(), null(), &secret, 6, 5, o) }
    });
    assert_ne!(rc, NEXTSSL_OK);
}

/// Streams through the C ABI: the result equals the one-shot call, a too-small buffer at final
/// keeps the stream open, verify is constant-time and ends the stream, handles are single-use.
/// sha256 / hmac-sha256 are pure Rust, so this also runs under Miri.
#[test]
fn streams_match_one_shot_and_keep_handle_rules() {
    let data: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
    let a = cs("sha256");
    let mut h = 0u64;
    // SAFETY: all pointers refer to live locals with matching lengths.
    unsafe {
        assert_eq!(nextssl_hash_start(a.as_ptr(), null(), &mut h), NEXTSSL_OK);
        for part in [
            &data[..0],
            &data[..1],
            &data[1..64],
            &data[64..65],
            &data[65..],
        ] {
            let d = inp(part);
            assert_eq!(nextssl_ctx_update(h, &d), NEXTSSL_OK);
        }
        // too small: nothing consumed, needed size reported
        let mut small = [0u8; 8];
        let mut o = outp(&mut small);
        assert_eq!(nextssl_ctx_final(h, 0, &mut o), NEXTSSL_ERR_BAD_OUTPUT_LEN);
        assert_eq!(o.len, 32);
        // wrong fixed length: stream still open
        let mut big = [0u8; 64];
        let mut o = outp(&mut big);
        assert_ne!(nextssl_ctx_final(h, 31, &mut o), NEXTSSL_OK);
        let mut o = outp(&mut big);
        assert_eq!(nextssl_ctx_final(h, 0, &mut o), NEXTSSL_OK);
        assert_eq!(&big[..o.len], &hash(false, "sha256", &data).1[..]);
        // the handle is gone after final
        let d = inp(b"x");
        assert_eq!(nextssl_ctx_update(h, &d), NEXTSSL_ERR_BAD_HANDLE);
        assert_eq!(nextssl_ctx_free(h), NEXTSSL_ERR_BAD_HANDLE);
        // a stream handle is not a DRBG handle and the other way round
        assert_eq!(nextssl_hash_start(a.as_ptr(), null(), &mut h), NEXTSSL_OK);
        assert_eq!(nextssl_drbg_free(h), NEXTSSL_ERR_BAD_HANDLE);
        assert_eq!(nextssl_ctx_free(h), NEXTSSL_OK);
        assert_eq!(nextssl_ctx_free(h), NEXTSSL_ERR_BAD_HANDLE);
        // null handle pointer
        assert_eq!(
            nextssl_hash_start(a.as_ptr(), null(), null_mut()),
            NEXTSSL_ERR_NULL_POINTER
        );

        // MAC: final gives the one-shot tag, verify checks it
        let m = cs("hmac-sha256");
        let key = [0x0bu8; 32];
        let k = inp(&key);
        let d = inp(&data);
        let mut one = [0u8; 32];
        let mut o = outp(&mut one);
        assert_eq!(
            nextssl_mac(m.as_ptr(), null(), &k, &d, 0, &mut o),
            NEXTSSL_OK
        );
        assert_eq!(
            nextssl_mac_start(m.as_ptr(), null(), &k, 0, &mut h),
            NEXTSSL_OK
        );
        assert_eq!(nextssl_ctx_update(h, &d), NEXTSSL_OK);
        let mut tag = [0u8; 32];
        let mut o = outp(&mut tag);
        assert_eq!(nextssl_ctx_final(h, 0, &mut o), NEXTSSL_OK);
        assert_eq!(tag, one);
        for (good, want) in [
            (true, NEXTSSL_OK),
            (false, NEXTSSL_ERR_AUTHENTICATION_FAILED),
        ] {
            assert_eq!(
                nextssl_mac_start(m.as_ptr(), null(), &k, 0, &mut h),
                NEXTSSL_OK
            );
            assert_eq!(nextssl_ctx_update(h, &d), NEXTSSL_OK);
            let mut t = one;
            if !good {
                t[0] ^= 1;
            }
            // wrong tag length: refused, stream stays open
            let short = inp(&t[..16]);
            assert_ne!(nextssl_ctx_verify(h, &short), NEXTSSL_OK);
            let ti = inp(&t);
            assert_eq!(nextssl_ctx_verify(h, &ti), want);
            assert_eq!(nextssl_ctx_free(h), NEXTSSL_ERR_BAD_HANDLE);
        }
        // verify on a hash stream is refused and keeps the stream
        assert_eq!(nextssl_hash_start(a.as_ptr(), null(), &mut h), NEXTSSL_OK);
        let ti = inp(&one);
        assert_ne!(nextssl_ctx_verify(h, &ti), NEXTSSL_OK);
        assert_eq!(nextssl_ctx_free(h), NEXTSSL_OK);
        // undeclared tag length at start
        assert_ne!(
            nextssl_mac_start(m.as_ptr(), null(), &k, 7, &mut h),
            NEXTSSL_OK
        );
        assert_eq!(h, 0);
    }
}

/// Key containers through the C ABI: export -> import round trip, safe policy, argument errors.
/// Not under Miri: ML-KEM key generation is too slow there; the pointer rules are covered above.
#[cfg(not(miri))]
#[test]
fn key_containers_round_trip() {
    let a = cs("ml-kem-768");
    let mut pk = vec![0u8; 1184];
    let mut sk = vec![0u8; 2400];
    let (mut po, mut so) = (outp(&mut pk), outp(&mut sk));
    // SAFETY: all pointers refer to live locals with matching lengths.
    unsafe {
        assert_eq!(
            nextssl_kem_keygen(a.as_ptr(), null(), &mut po, &mut so),
            NEXTSSL_OK
        );
        for (which, raw) in [(0u32, &pk), (1u32, &sk)] {
            for format in [0u32, 1] {
                let r = inp(raw);
                let (rc, doc) = grow(|o| nextssl_key_export(a.as_ptr(), which, &r, format, o));
                assert_eq!(rc, NEXTSSL_OK);
                let d = inp(&doc);
                let mut id = vec![0u8; 64];
                let mut key = vec![0u8; 4096];
                let (mut io, mut ko) = (outp(&mut id), outp(&mut key));
                assert_eq!(nextssl_key_import(&d, which, &mut io, &mut ko), NEXTSSL_OK);
                assert_eq!(&id[..io.len], b"ml-kem-768");
                assert_eq!(&key[..ko.len], &raw[..]);
                // public where private is expected and the other way round
                let (mut io, mut ko) = (outp(&mut id), outp(&mut key));
                assert_ne!(
                    nextssl_key_import(&d, 1 - which, &mut io, &mut ko),
                    NEXTSSL_OK
                );
            }
        }
        let r = inp(&pk);
        let mut buf = [0u8; 8];
        let mut o = outp(&mut buf);
        assert_eq!(
            nextssl_key_export(a.as_ptr(), 2, &r, 0, &mut o),
            NEXTSSL_ERR_INVALID_INPUT
        );
        assert_eq!(
            nextssl_key_export(a.as_ptr(), 0, &r, 2, &mut o),
            NEXTSSL_ERR_INVALID_INPUT
        );
        let h = cs("sha256");
        assert_ne!(nextssl_key_export(h.as_ptr(), 0, &r, 0, &mut o), NEXTSSL_OK);
    }
}

/// F3: the sealed stateful signature is released only through ctx_final, a too-small
/// `new_state` buffer leaves no handle behind, and a sealed signature takes no input.
#[cfg(not(miri))]
#[test]
fn stateful_signature_is_sealed_until_released() {
    // wasm32-wasip1 has no threads (spawn: Unsupported, wasm-test 1/2 run 49456704526); its main stack is
    // already 64 MiB (-zstack-size in docker/test.sh), so the body runs there directly.
    #[cfg(target_family = "wasm")]
    sealed_body();
    // hbs-lms keeps its private key on the stack: more than the 2 MiB of a test thread
    // (stack overflow on linux-arm64, SEGV under ASan). Same 64 MiB as the KAT workers.
    #[cfg(not(target_family = "wasm"))]
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(sealed_body)
        .expect("spawn")
        .join()
        .expect("sealed stateful signature test");
}

#[cfg(not(miri))]
fn sealed_body() {
    // small trees, quick key generation; whichever this build has
    let Some(id) = ["lms-sha256-h5-w8", "xmss-sha2-10-256"]
        .into_iter()
        .find(|id| crate::reg::lookup(id).is_some())
    else {
        eprintln!("no small stateful signature in this build; test not run");
        return;
    };
    let a = cs(id);
    let mut pk = vec![0u8; 1 << 12];
    let mut st = vec![0u8; 1 << 20];
    let (mut po, mut so) = (outp(&mut pk), outp(&mut st));
    // SAFETY: all pointers refer to live locals with matching lengths.
    unsafe {
        assert_eq!(
            nextssl_root_stateful_keygen(a.as_ptr(), null(), &mut po, &mut so),
            NEXTSSL_OK
        );
        pk.truncate(po.len);
        st.truncate(so.len);
        let (s, m) = (inp(&st), inp(b"sealed"));

        // new_state buffer too small: error, and no handle
        let mut tiny = [0u8; 1];
        let mut o = outp(&mut tiny);
        let mut h = 7u64;
        let rc = nextssl_root_stateful_sign_sealed(a.as_ptr(), null(), &s, &m, &mut o, &mut h);
        assert_eq!(rc, NEXTSSL_ERR_BAD_OUTPUT_LEN);
        assert_eq!(h, 0);

        // normal use: store new_state, then release the signature
        let mut ns = vec![0u8; st.len() + 64];
        let mut o = outp(&mut ns);
        assert_eq!(
            nextssl_root_stateful_sign_sealed(a.as_ptr(), null(), &s, &m, &mut o, &mut h),
            NEXTSSL_OK
        );
        ns.truncate(o.len);
        assert_ne!(h, 0);
        let (rc, sig) = grow(|o| nextssl_ctx_final(h, 0, o));
        assert_eq!(rc, NEXTSSL_OK);
        let (k, si) = (inp(&pk), inp(&sig));
        assert_eq!(
            nextssl_root_stateful_verify(a.as_ptr(), null(), &k, &m, &si),
            NEXTSSL_OK
        );
        assert_eq!(nextssl_ctx_free(h), NEXTSSL_ERR_BAD_HANDLE);

        // input to a sealed signature is refused and discards it
        let s2 = inp(&ns);
        let mut ns2 = vec![0u8; st.len() + 64];
        let mut o = outp(&mut ns2);
        assert_eq!(
            nextssl_root_stateful_sign_sealed(a.as_ptr(), null(), &s2, &m, &mut o, &mut h),
            NEXTSSL_OK
        );
        let d = inp(b"x");
        assert_ne!(nextssl_ctx_update(h, &d), NEXTSSL_OK);
        let mut buf = vec![0u8; 1 << 16];
        let mut o = outp(&mut buf);
        assert_eq!(nextssl_ctx_final(h, 0, &mut o), NEXTSSL_ERR_BAD_HANDLE);
    }
}
