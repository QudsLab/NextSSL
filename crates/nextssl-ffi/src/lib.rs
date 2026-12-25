//! C ABI for NextSSL. Every export is prefixed `nextssl_`.
//!
//! Return value: `NEXTSSL_OK` (0) or a positive error code (see the `NEXTSSL_ERR_*` constants).
//! Output is never truncated: when `out_cap` is too small the call fails with
//! `NEXTSSL_ERR_BAD_OUTPUT_LEN`, and `*out_len` is set to the required size.
//! `nextssl_*` functions use the safe API (safe + standard tiers); `nextssl_root_*` use the
//! root API (any tier).

#![allow(clippy::missing_safety_doc)]

use core::ffi::c_char;

#[cfg(any(all(test, not(miri)), feature = "one-table"))]
mod abi_sweep;
#[cfg(test)]
mod abi_tests;
mod boundary;
mod defaults;
mod exports;
mod handles;
mod json;
mod label;
pub mod ops;
#[cfg(not(feature = "one-table"))]
mod tls;

pub use boundary::{NextsslIn, NextsslOut};
pub use exports::*;

/// `nextssl_tls_state` flags.
/// The handshake has not finished.
pub const NEXTSSL_TLS_HANDSHAKING: u32 = 1;
/// `nextssl_tls_pull` has bytes for the peer.
pub const NEXTSSL_TLS_WANTS_WRITE: u32 = 2;
/// Plaintext is waiting for `nextssl_tls_read`.
pub const NEXTSSL_TLS_READABLE: u32 = 4;
/// The peer sent close_notify: no more plaintext will come.
pub const NEXTSSL_TLS_PEER_CLOSED: u32 = 8;
/// The connection can take more bytes from the peer (`nextssl_tls_push`).
pub const NEXTSSL_TLS_WANTS_READ: u32 = 16;
/// A fatal error ended the connection (`nextssl_tls_info_json` says which); pull once more to
/// send the alert, then free it.
pub const NEXTSSL_TLS_FAILED: u32 = 32;

/// Version of the C ABI; bumped on any incompatible change.
pub const NEXTSSL_ABI_VERSION: u32 = 1;

pub const NEXTSSL_OK: i32 = 0;
pub const NEXTSSL_ERR_UNKNOWN_ALGORITHM: i32 = 1;
pub const NEXTSSL_ERR_WRONG_KIND: i32 = 2;
pub const NEXTSSL_ERR_TIER_NOT_ALLOWED: i32 = 3;
pub const NEXTSSL_ERR_PARAM: i32 = 4;
pub const NEXTSSL_ERR_PARAM_UNKNOWN: i32 = 5;
pub const NEXTSSL_ERR_PARAM_TYPE: i32 = 6;
pub const NEXTSSL_ERR_PARAM_RANGE: i32 = 7;
pub const NEXTSSL_ERR_INVALID_LENGTH: i32 = 8;
pub const NEXTSSL_ERR_INVALID_INPUT: i32 = 9;
pub const NEXTSSL_ERR_BAD_OUTPUT_LEN: i32 = 10;
pub const NEXTSSL_ERR_BACKEND: i32 = 11;
pub const NEXTSSL_ERR_UNSUPPORTED: i32 = 12;
pub const NEXTSSL_ERR_UNIMPLEMENTED: i32 = 13;
pub const NEXTSSL_ERR_AUTHENTICATION_FAILED: i32 = 14;
pub const NEXTSSL_ERR_NOT_INSTANTIATED: i32 = 15;
pub const NEXTSSL_ERR_RESEED_REQUIRED: i32 = 16;
pub const NEXTSSL_ERR_ENTROPY_FAILURE: i32 = 17;
pub const NEXTSSL_ERR_WORK_LIMIT: i32 = 18;
pub const NEXTSSL_ERR_KEY_EXHAUSTED: i32 = 19;
pub const NEXTSSL_ERR_PERSIST_FAILED: i32 = 20;
pub const NEXTSSL_ERR_PROTOCOL_ABORTED: i32 = 21;
pub const NEXTSSL_ERR_NULL_POINTER: i32 = 100;
pub const NEXTSSL_ERR_PANIC: i32 = 101;
pub const NEXTSSL_ERR_BAD_HANDLE: i32 = 102;

/// Static message for an error code, NUL-terminated.
pub(crate) fn error_message(code: i32) -> &'static str {
    match code {
        0 => "ok\0",
        1 => "unknown algorithm\0",
        2 => "algorithm is of a different kind\0",
        3 => "algorithm tier is not allowed through this entry point (use nextssl_root_*)\0",
        4 => "required parameter missing\0",
        5 => "unknown parameter\0",
        6 => "parameter has the wrong type\0",
        7 => "parameter out of range\0",
        8 => "a length is outside the permitted range\0",
        9 => "malformed or non-canonical input\0",
        10 => "output buffer too small; the required size is in out.len\0",
        11 => "algorithm backend failed\0",
        12 => "operation not supported by this algorithm\0",
        13 => "algorithm is not implemented yet\0",
        14 => "authentication failed (invalid tag, signature, proof or password)\0",
        15 => "DRBG is not instantiated\0",
        16 => "DRBG reseed required\0",
        17 => "entropy source failure\0",
        18 => "proof-of-work work limit reached\0",
        19 => "stateful signature key is exhausted\0",
        20 => "key state could not be persisted\0",
        21 => "protocol aborted\0",
        100 => "null pointer argument\0",
        101 => "internal panic caught at the ABI boundary\0",
        102 => "unknown or already released handle\0",
        _ => "unknown error code\0",
    }
}

/// The algorithm table the generic ABI (`ops`, `json`) works on: the whole registry, or with feature
/// `one-table` the table a per-algorithm module installs with [`set_one_table`] (tools/wasm_algos.py).
pub(crate) mod reg {
    pub use nextssl_registry::*;

    #[cfg(feature = "one-table")]
    pub(crate) static ONE: std::sync::OnceLock<&'static [AlgoInfo]> = std::sync::OnceLock::new();

    /// The table every lookup and constructor of the ABI uses (empty until a module installs its table).
    #[cfg(feature = "one-table")]
    pub fn all() -> &'static [AlgoInfo] {
        ONE.get().copied().unwrap_or(&[])
    }

    /// Finds an algorithm by id or alias in [`all`].
    #[cfg(feature = "one-table")]
    pub fn lookup(name: &str) -> Option<&'static AlgoInfo> {
        lookup_in(all(), name)
    }
}

/// One-algorithm builds: installs the module's table (its algorithm first). The first call wins; later
/// calls are ignored. The module crate calls it from its exported `nextssl_module_init`.
#[cfg(feature = "one-table")]
pub fn set_one_table(table: &'static [nextssl_registry::AlgoInfo]) {
    let _ = reg::ONE.set(table);
}

/// One-algorithm builds: the generic round trip of the module's own algorithm (the first table entry)
/// through this ABI, as the registry sweep does it. 0 = passed, -1 = a kind the sweep does not drive,
/// otherwise the ABI error code. The module crate exports it as `nextssl_selftest`; tools/wasm_algos.py
/// runs that in wasmtime for every module.
#[cfg(feature = "one-table")]
pub fn one_selftest() -> i32 {
    let Some(a) = reg::all().first() else {
        return NEXTSSL_ERR_UNKNOWN_ALGORITHM;
    };
    use std::panic::{catch_unwind, AssertUnwindSafe};
    match catch_unwind(AssertUnwindSafe(|| abi_sweep::sweep_one(a))) {
        Ok(Ok(abi_sweep::Swept::Ok)) => NEXTSSL_OK,
        Ok(Ok(abi_sweep::Swept::NotSwept)) => -1,
        Ok(Err(rc)) => rc,
        Err(_) => NEXTSSL_ERR_PANIC,
    }
}

#[cfg(not(feature = "one-table"))]
mod envelope;
#[cfg(not(feature = "one-table"))]
pub use envelope::*;

/// Library version as a static NUL-terminated string.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn nextssl_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

#[cfg(all(test, not(feature = "one-table")))]
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use std::ffi::CString;

    type F =
        unsafe extern "C" fn(*const c_char, *const u8, usize, *mut u8, usize, *mut usize) -> i32;

    fn call(f: F, alg: &str, data: &[u8], cap: usize) -> (i32, Vec<u8>, usize) {
        let alg = CString::new(alg).unwrap();
        let mut out = vec![0u8; cap];
        let mut n = 0usize;
        // SAFETY: all pointers come from live Rust values with matching lengths.
        let rc = unsafe {
            f(
                alg.as_ptr(),
                data.as_ptr(),
                data.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut n,
            )
        };
        (rc, out, n)
    }

    #[test]
    fn hash_and_buffer_rules() {
        let (rc, out, n) = call(nextssl_hash, "sha256", b"abc", 32);
        assert_eq!((rc, n), (NEXTSSL_OK, 32));
        assert_eq!(out[0], 0xba);
        let (rc, _, n) = call(nextssl_hash, "sha256", b"abc", 31);
        assert_eq!((rc, n), (NEXTSSL_ERR_BAD_OUTPUT_LEN, 32));
        let (rc, _, _) = call(nextssl_hash, "nope", b"", 64);
        assert_eq!(rc, NEXTSSL_ERR_UNKNOWN_ALGORITHM);
        let (rc, _, _) = call(nextssl_decode, "base64", b"Zg", 16);
        assert_eq!(rc, NEXTSSL_ERR_INVALID_INPUT);
        // blake2b-512 is C-backed; Miri cannot call foreign functions (covered natively + ASan).
        #[cfg(not(miri))]
        {
            let (rc, _, _) = call(nextssl_root_hash, "blake2b-512", b"", 64);
            assert_eq!(rc, NEXTSSL_OK);
        }
        let (rc, _, _) = call(nextssl_root_hash, "sha256", b"", 32);
        assert_eq!(rc, NEXTSSL_OK);
    }

    #[test]
    fn null_pointers_rejected() {
        let mut n = 0usize;
        // SAFETY: null `alg` is detected before any dereference.
        let rc = unsafe {
            nextssl_hash(
                core::ptr::null(),
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
                &mut n,
            )
        };
        assert_eq!(rc, NEXTSSL_ERR_NULL_POINTER);
    }
}

#[cfg(all(test, not(feature = "one-table")))]
#[allow(unsafe_code)]
mod envelope_tests {
    use super::*;
    use std::ffi::CString;

    fn cs(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    #[test]
    fn encrypt_decrypt_round_trip_buffer_rules_and_tamper() {
        let (alg, key, aad, pt) = (cs("xchacha20-poly1305"), [7u8; 32], b"aad", b"payload");
        let mut env = vec![0u8; 512];
        let mut n = 0usize;
        // SAFETY: pointers come from live Rust values with matching lengths.
        let rc = unsafe {
            nextssl_encrypt_with_key(
                alg.as_ptr(),
                key.as_ptr(),
                32,
                aad.as_ptr(),
                3,
                pt.as_ptr(),
                pt.len(),
                env.as_mut_ptr(),
                env.len(),
                &mut n,
            )
        };
        assert_eq!(rc, NEXTSSL_OK);
        env.truncate(n);
        // too-small output buffer reports the needed size and fails
        let mut small = [0u8; 4];
        let mut need = 0usize;
        // SAFETY: as above.
        let rc = unsafe {
            nextssl_encrypt_with_key(
                alg.as_ptr(),
                key.as_ptr(),
                32,
                aad.as_ptr(),
                3,
                pt.as_ptr(),
                pt.len(),
                small.as_mut_ptr(),
                small.len(),
                &mut need,
            )
        };
        assert_eq!(rc, NEXTSSL_ERR_BAD_OUTPUT_LEN);
        assert!(need > 4);

        let dec = |env: &[u8], key: &[u8]| {
            let mut out = vec![0u8; 64];
            let mut n = 0usize;
            // SAFETY: as above.
            let rc = unsafe {
                nextssl_decrypt(
                    key.as_ptr(),
                    key.len(),
                    aad.as_ptr(),
                    3,
                    env.as_ptr(),
                    env.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut n,
                )
            };
            out.truncate(n);
            (rc, out)
        };
        assert_eq!(dec(&env, &key), (NEXTSSL_OK, pt.to_vec()));
        assert_eq!(dec(&env, &[8u8; 32]).0, NEXTSSL_ERR_AUTHENTICATION_FAILED);
        assert_ne!(dec(&env, &[7u8; 16]).0, NEXTSSL_OK);
        let mut bad = env.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_ne!(dec(&bad, &key).0, NEXTSSL_OK);
        // unknown algorithm, null pointers
        let nope = cs("md5");
        let mut n2 = 0usize;
        // SAFETY: as above.
        let rc = unsafe {
            nextssl_encrypt_with_key(
                nope.as_ptr(),
                key.as_ptr(),
                32,
                aad.as_ptr(),
                3,
                pt.as_ptr(),
                pt.len(),
                env.as_mut_ptr(),
                env.len(),
                &mut n2,
            )
        };
        assert_eq!(rc, NEXTSSL_ERR_UNKNOWN_ALGORITHM);
        // SAFETY: null `alg` is detected before any dereference.
        let rc = unsafe {
            nextssl_encrypt_with_key(
                core::ptr::null(),
                key.as_ptr(),
                32,
                aad.as_ptr(),
                3,
                pt.as_ptr(),
                pt.len(),
                env.as_mut_ptr(),
                env.len(),
                &mut n2,
            )
        };
        assert_eq!(rc, NEXTSSL_ERR_NULL_POINTER);
    }

    #[test]
    fn sign_verify_round_trip() {
        let (alg, seed, aad, msg) = (cs("ed25519"), [9u8; 32], b"", b"message");
        let (pk, _) =
            nextssl::keypair_from_seed("ed25519", &seed, nextssl::SeedMode::Native).unwrap();
        let mut env = vec![0u8; 512];
        let mut n = 0usize;
        // SAFETY: pointers come from live Rust values with matching lengths.
        let rc = unsafe {
            nextssl_sign(
                alg.as_ptr(),
                seed.as_ptr(),
                32,
                aad.as_ptr(),
                0,
                msg.as_ptr(),
                msg.len(),
                env.as_mut_ptr(),
                env.len(),
                &mut n,
            )
        };
        assert_eq!(rc, NEXTSSL_OK);
        env.truncate(n);
        let verify = |env: &[u8], alg: &CString| {
            let mut out = vec![0u8; 64];
            let mut n = 0usize;
            // SAFETY: as above.
            let rc = unsafe {
                nextssl_verify(
                    alg.as_ptr(),
                    pk.as_bytes().as_ptr(),
                    32,
                    aad.as_ptr(),
                    0,
                    env.as_ptr(),
                    env.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut n,
                )
            };
            out.truncate(n);
            (rc, out)
        };
        assert_eq!(verify(&env, &alg), (NEXTSSL_OK, msg.to_vec()));
        assert_ne!(verify(&env, &cs("ml-dsa-65")).0, NEXTSSL_OK);
        let mut bad = env.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_ne!(verify(&bad, &alg).0, NEXTSSL_OK);
    }
}
