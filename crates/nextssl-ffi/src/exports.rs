//! The generic C ABI: every registered algorithm, by name.
//!
//! Naming: `nextssl_<op>` reaches only `safe` and `standard` tiers (an explicit
//! `NEXTSSL_ERR_TIER_NOT_ALLOWED` otherwise); `nextssl_root_<op>` reaches every tier. Kinds that
//! are root-only by policy (pke, pake, stateful signatures, zk, threshold, he, vdf, prng, h2c, oprf) exist only
//! as `nextssl_root_*`.
//!
//! Arguments: `alg` is an algorithm id or alias (NUL-terminated UTF-8). `params` is null or
//! `name=value;name=value` using the algorithm's declared parameters (`nextssl_algorithm_info_json`
//! lists them; `bytes` values are hex). Byte inputs are `nextssl_in*`, byte outputs are
//! `nextssl_out*`. The return value is `NEXTSSL_OK` or a `NEXTSSL_ERR_*` code; verification
//! functions return `NEXTSSL_ERR_AUTHENTICATION_FAILED` for "invalid".
//!
//! Pointer contract for every function here: pointers are null only where stated, `nextssl_in`
//! and `nextssl_out` structs are aligned and readable/writable, the memory they reference stays
//! valid for the call, and output buffers do not overlap each other or any input.

#![allow(unsafe_code)]
#![allow(clippy::missing_safety_doc, clippy::too_many_arguments)]

#[cfg(not(feature = "one-table"))]
use crate::boundary::out_bytes;
use crate::boundary::{
    buf_alloc, buf_free, input, name, opt_text, put, reserve, run, run_unit, tr, NextsslIn,
    NextsslOut,
};
#[cfg(not(feature = "one-table"))]
use crate::tls;
use crate::{handles, json, label, ops, NEXTSSL_ERR_BAD_HANDLE, NEXTSSL_ERR_BAD_OUTPUT_LEN};
use crate::{NEXTSSL_ERR_NULL_POINTER, NEXTSSL_OK};
use core::ffi::c_char;
use nextssl_registry::Policy;

macro_rules! n {
    ($p:expr) => {
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        tr!(unsafe { name($p) })
    };
}
macro_rules! t {
    ($p:expr) => {
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        tr!(unsafe { opt_text($p) })
    };
}
macro_rules! i {
    ($p:expr) => {
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        tr!(unsafe { input($p) })
    };
}

// ---- implementations (policy-generic) ----------------------------------------------------------

mod imp {
    use super::*;

    pub unsafe fn hash(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        data: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, d) = (n!(alg), t!(params), i!(data));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::hash(pol, a, p, d)) }
    }

    pub unsafe fn hash_label(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        data: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, d) = (t!(alg), t!(params), i!(data));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || label::hash_label(pol, a, p, d)) }
    }

    pub unsafe fn hash_label_verify(
        pol: Policy,
        label: *const NextsslIn,
        data: *const NextsslIn,
        is_default: *mut u32,
    ) -> i32 {
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        if !unsafe { put(is_default, 0) } {
            return NEXTSSL_ERR_NULL_POINTER;
        }
        let (l, d) = (i!(label), i!(data));
        run_unit(|| {
            let same = label::hash_label_verify(pol, l, d)?;
            // SAFETY: `is_default` was checked non-null and written above.
            unsafe { put(is_default, u32::from(same)) };
            Ok(())
        })
    }

    pub unsafe fn encode(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        data: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, d) = (n!(alg), t!(params), i!(data));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::encode(pol, a, p, d)) }
    }

    pub unsafe fn decode(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        data: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, d) = (n!(alg), t!(params), i!(data));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::decode(pol, a, p, d)) }
    }

    pub unsafe fn xof(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        data: *const NextsslIn,
        want: usize,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, d) = (n!(alg), t!(params), i!(data));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::xof(pol, a, p, d, want)) }
    }

    pub unsafe fn checksum(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        data: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, d) = (n!(alg), t!(params), i!(data));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::checksum(pol, a, p, d)) }
    }

    pub unsafe fn mac(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        key: *const NextsslIn,
        data: *const NextsslIn,
        tag_len: usize,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, k, d) = (n!(alg), t!(params), i!(key), i!(data));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::mac(pol, a, p, k, d, tag_len)) }
    }

    pub unsafe fn mac_verify(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        key: *const NextsslIn,
        data: *const NextsslIn,
        tag: *const NextsslIn,
    ) -> i32 {
        let (a, p, k, d, g) = (n!(alg), t!(params), i!(key), i!(data), i!(tag));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[], || ops::mac_verify(pol, a, p, k, d, g)) }
    }

    pub unsafe fn kdf(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        ikm: *const NextsslIn,
        salt: *const NextsslIn,
        info: *const NextsslIn,
        want: usize,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, k, s, f) = (n!(alg), t!(params), i!(ikm), i!(salt), i!(info));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::kdf(pol, a, p, k, s, f, want)) }
    }

    pub unsafe fn pwhash(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        password: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, w) = (n!(alg), t!(params), i!(password));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::pwhash(pol, a, p, w)) }
    }

    pub unsafe fn pwhash_salted(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        password: *const NextsslIn,
        salt: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, w, s) = (n!(alg), t!(params), i!(password), i!(salt));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::pwhash_salted(pol, a, p, w, s)) }
    }

    pub unsafe fn pwhash_verify(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        password: *const NextsslIn,
        phc: *const NextsslIn,
    ) -> i32 {
        let (a, p, w, h) = (n!(alg), t!(params), i!(password), i!(phc));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[], || ops::pwhash_verify(pol, a, p, w, h)) }
    }

    pub unsafe fn pwhash_derive(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        password: *const NextsslIn,
        salt: *const NextsslIn,
        want: usize,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, w, s) = (n!(alg), t!(params), i!(password), i!(salt));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::pwhash_derive(pol, a, p, w, s, want)) }
    }

    pub unsafe fn aead_seal(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        key: *const NextsslIn,
        nonce: *const NextsslIn,
        aad: *const NextsslIn,
        pt: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, k, nc, ad, m) = (n!(alg), t!(params), i!(key), i!(nonce), i!(aad), i!(pt));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::aead_seal(pol, a, p, k, nc, ad, m)) }
    }

    pub unsafe fn aead_open(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        key: *const NextsslIn,
        nonce: *const NextsslIn,
        aad: *const NextsslIn,
        ct: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, k, nc, ad, c) = (n!(alg), t!(params), i!(key), i!(nonce), i!(aad), i!(ct));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::aead_open(pol, a, p, k, nc, ad, c)) }
    }

    #[allow(clippy::too_many_arguments)]
    pub unsafe fn aeadnsec_seal(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        key: *const NextsslIn,
        npub: *const NextsslIn,
        nsec: *const NextsslIn,
        aad: *const NextsslIn,
        pt: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, k, nc, ns) = (n!(alg), t!(params), i!(key), i!(npub), i!(nsec));
        let (ad, m) = (i!(aad), i!(pt));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::aeadnsec_seal(pol, a, p, k, nc, ns, ad, m)) }
    }

    #[allow(clippy::too_many_arguments)]
    pub unsafe fn aeadnsec_open(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        key: *const NextsslIn,
        npub: *const NextsslIn,
        aad: *const NextsslIn,
        ct: *const NextsslIn,
        pt: *mut NextsslOut,
        nsec: *mut NextsslOut,
    ) -> i32 {
        let (a, p, k, nc, ad, c) = (n!(alg), t!(params), i!(key), i!(npub), i!(aad), i!(ct));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[pt, nsec], || ops::aeadnsec_open(pol, a, p, k, nc, ad, c)) }
    }

    pub unsafe fn aeadnsec_nsec_len(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        len: *mut usize,
    ) -> i32 {
        if len.is_null() {
            return NEXTSSL_ERR_NULL_POINTER;
        }
        let (a, p) = (n!(alg), t!(params));
        run_unit(|| {
            let l = ops::aeadnsec_nsec_len(pol, a, p)?;
            // SAFETY: `len` was checked non-null and is writable per the contract.
            unsafe { put(len, l) };
            Ok(())
        })
    }

    pub unsafe fn blockcipher(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        key: *const NextsslIn,
        block: *const NextsslIn,
        out: *mut NextsslOut,
        decrypt: bool,
    ) -> i32 {
        let (a, p, k, b) = (n!(alg), t!(params), i!(key), i!(block));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::blockcipher(pol, a, p, k, b, decrypt)) }
    }

    pub unsafe fn stream_apply(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        key: *const NextsslIn,
        nonce: *const NextsslIn,
        data: *const NextsslIn,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, k, nc, d) = (n!(alg), t!(params), i!(key), i!(nonce), i!(data));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::stream_apply(pol, a, p, k, nc, d)) }
    }

    pub unsafe fn blockmode(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        key: *const NextsslIn,
        nonce: *const NextsslIn,
        data: *const NextsslIn,
        out: *mut NextsslOut,
        decrypt: bool,
    ) -> i32 {
        let (a, p, k, nc, d) = (n!(alg), t!(params), i!(key), i!(nonce), i!(data));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::blockmode(pol, a, p, k, nc, d, decrypt)) }
    }

    pub unsafe fn mode(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        cipher: *const c_char,
        cipher_params: *const c_char,
        key: *const NextsslIn,
        iv: *const NextsslIn,
        data: *const NextsslIn,
        out: *mut NextsslOut,
        decrypt: bool,
    ) -> i32 {
        let (a, p, c, cp) = (n!(alg), t!(params), n!(cipher), t!(cipher_params));
        let (k, v, d) = (i!(key), i!(iv), i!(data));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::mode(pol, a, p, c, cp, k, v, d, decrypt)) }
    }

    pub unsafe fn rng_fill(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        want: usize,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p) = (n!(alg), t!(params));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[out], || ops::rng_fill(pol, a, p, want)) }
    }

    pub unsafe fn drbg_new(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        entropy: *const NextsslIn,
        nonce: *const NextsslIn,
        pers: *const NextsslIn,
        handle: *mut u64,
    ) -> i32 {
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        if !unsafe { put(handle, 0) } {
            return NEXTSSL_ERR_NULL_POINTER;
        }
        let (a, p, e, nc, ps) = (n!(alg), t!(params), i!(entropy), i!(nonce), i!(pers));
        run_unit(|| {
            let h = ops::drbg_new(pol, a, p, e, nc, ps)?;
            // SAFETY: `handle` was checked non-null and written above under the caller's contract.
            unsafe { put(handle, h) };
            Ok(())
        })
    }

    /// Writes 0 to `handle`, runs `start`, then writes the new handle.
    pub unsafe fn stream_start(
        handle: *mut u64,
        start: impl FnOnce() -> Result<u64, ops::Fail>,
    ) -> i32 {
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        if !unsafe { put(handle, 0) } {
            return NEXTSSL_ERR_NULL_POINTER;
        }
        run_unit(|| {
            let h = start()?;
            // SAFETY: `handle` was checked non-null and written above under the caller's contract.
            unsafe { put(handle, h) };
            Ok(())
        })
    }

    pub unsafe fn keygen2(
        run_with: impl FnOnce() -> ops::R,
        pk: *mut NextsslOut,
        sk: *mut NextsslOut,
    ) -> i32 {
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[pk, sk], run_with) }
    }

    pub unsafe fn pow_solve(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        challenge: *const NextsslIn,
        difficulty: u32,
        max_work: u64,
        out: *mut NextsslOut,
    ) -> i32 {
        let (a, p, c) = (n!(alg), t!(params), i!(challenge));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe {
            run(&[out], || {
                ops::pow_solve(pol, a, p, c, difficulty, max_work)
            })
        }
    }

    pub unsafe fn pow_verify(
        pol: Policy,
        alg: *const c_char,
        params: *const c_char,
        challenge: *const NextsslIn,
        solution: *const NextsslIn,
        difficulty: u32,
    ) -> i32 {
        let (a, p, c, s) = (n!(alg), t!(params), i!(challenge), i!(solution));
        // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
        unsafe { run(&[], || ops::pow_verify(pol, a, p, c, s, difficulty)) }
    }
}

// ---- keyless -------------------------------------------------------------------------------------

/// Hash `data` with a safe/standard algorithm, with parameters. `out` receives the digest.
#[no_mangle]
pub unsafe extern "C" fn nextssl_hash_with(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::hash(Policy::Safe, alg, params, data, out) }
}

/// Hash `data` with an algorithm of any tier, with parameters.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_hash_with(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::hash(Policy::Any, alg, params, data, out) }
}

/// Hash `data` (safe/standard) into a self-describing label, `nxh1:<algorithm>:<hex digest>[:<params>]`.
/// `alg` null or empty: the default hash of this library's profile (`nextssl_default_algorithm`).
/// A label is not a signature or MAC, and not for passwords (`nextssl_pwhash`). An algorithm that is given a
/// secret `key` parameter is `NEXTSSL_ERR_UNSUPPORTED`: the label is public.
#[no_mangle]
pub unsafe extern "C" fn nextssl_hash_label(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::hash_label(Policy::Safe, alg, params, data, out) }
}

/// Hash `data` into a self-describing label with an algorithm of any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_hash_label(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::hash_label(Policy::Any, alg, params, data, out) }
}

/// Check `data` against a label, with the algorithm and parameters the label names (safe/standard).
/// `NEXTSSL_OK` = it matches, `AUTHENTICATION_FAILED` = it does not. `*is_default` = 1 when it matches and the
/// label uses today's default hash; 0 on a match means a new label would use another algorithm.
#[no_mangle]
pub unsafe extern "C" fn nextssl_hash_label_verify(
    label: *const NextsslIn,
    data: *const NextsslIn,
    is_default: *mut u32,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::hash_label_verify(Policy::Safe, label, data, is_default) }
}

/// Check `data` against a label that names an algorithm of any tier: for old labels whose algorithm has left
/// the safe tiers.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_hash_label_verify(
    label: *const NextsslIn,
    data: *const NextsslIn,
    is_default: *mut u32,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::hash_label_verify(Policy::Any, label, data, is_default) }
}

/// Encode `data` (safe/standard), with parameters (for example `hrp=bc` for bech32).
#[no_mangle]
pub unsafe extern "C" fn nextssl_encode_with(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::encode(Policy::Safe, alg, params, data, out) }
}

/// Encode `data` (any tier), with parameters.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_encode_with(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::encode(Policy::Any, alg, params, data, out) }
}

/// Strictly decode `data` (safe/standard), with parameters.
#[no_mangle]
pub unsafe extern "C" fn nextssl_decode_with(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::decode(Policy::Safe, alg, params, data, out) }
}

/// Strictly decode `data` (any tier), with parameters.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_decode_with(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::decode(Policy::Any, alg, params, data, out) }
}

/// Extendable-output function (safe/standard): exactly `want` bytes (1..=16 MiB) into `out`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_xof(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    want: usize,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::xof(Policy::Safe, alg, params, data, want, out) }
}

/// Extendable-output function, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_xof(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    want: usize,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::xof(Policy::Any, alg, params, data, want, out) }
}

/// Non-cryptographic checksum (CRC, Adler, ...), safe/standard tiers only.
#[no_mangle]
pub unsafe extern "C" fn nextssl_checksum(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::checksum(Policy::Safe, alg, params, data, out) }
}

/// Non-cryptographic checksum, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_checksum(
    alg: *const c_char,
    params: *const c_char,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::checksum(Policy::Any, alg, params, data, out) }
}

// ---- MAC, KDF, password hashing -------------------------------------------------------------------

/// MAC tag (safe/standard). `tag_len` 0 selects the longest tag the MAC declares; any other
/// value must be a declared tag length.
#[no_mangle]
pub unsafe extern "C" fn nextssl_mac(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    data: *const NextsslIn,
    tag_len: usize,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::mac(Policy::Safe, alg, params, key, data, tag_len, out) }
}

/// MAC tag, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_mac(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    data: *const NextsslIn,
    tag_len: usize,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::mac(Policy::Any, alg, params, key, data, tag_len, out) }
}

/// Constant-time MAC check (safe/standard). `NEXTSSL_OK` = valid, `AUTHENTICATION_FAILED` = wrong tag.
#[no_mangle]
pub unsafe extern "C" fn nextssl_mac_verify(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    data: *const NextsslIn,
    tag: *const NextsslIn,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::mac_verify(Policy::Safe, alg, params, key, data, tag) }
}

/// Constant-time MAC check, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_mac_verify(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    data: *const NextsslIn,
    tag: *const NextsslIn,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::mac_verify(Policy::Any, alg, params, key, data, tag) }
}

/// Key derivation (safe/standard): exactly `want` bytes (1..=16 MiB), or an error if the KDF
/// cannot produce that many.
#[no_mangle]
pub unsafe extern "C" fn nextssl_kdf(
    alg: *const c_char,
    params: *const c_char,
    ikm: *const NextsslIn,
    salt: *const NextsslIn,
    info: *const NextsslIn,
    want: usize,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::kdf(Policy::Safe, alg, params, ikm, salt, info, want, out) }
}

/// Key derivation, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_kdf(
    alg: *const c_char,
    params: *const c_char,
    ikm: *const NextsslIn,
    salt: *const NextsslIn,
    info: *const NextsslIn,
    want: usize,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::kdf(Policy::Any, alg, params, ikm, salt, info, want, out) }
}

/// Password hash as a PHC string with a fresh random salt (safe/standard).
#[no_mangle]
pub unsafe extern "C" fn nextssl_pwhash(
    alg: *const c_char,
    params: *const c_char,
    password: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::pwhash(Policy::Safe, alg, params, password, out) }
}

/// Password hash as a PHC string with a fresh random salt, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pwhash(
    alg: *const c_char,
    params: *const c_char,
    password: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::pwhash(Policy::Any, alg, params, password, out) }
}

/// Password hash as a PHC string with a caller-supplied salt (safe/standard).
#[no_mangle]
pub unsafe extern "C" fn nextssl_pwhash_salted(
    alg: *const c_char,
    params: *const c_char,
    password: *const NextsslIn,
    salt: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::pwhash_salted(Policy::Safe, alg, params, password, salt, out) }
}

/// Password hash as a PHC string with a caller-supplied salt, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pwhash_salted(
    alg: *const c_char,
    params: *const c_char,
    password: *const NextsslIn,
    salt: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::pwhash_salted(Policy::Any, alg, params, password, salt, out) }
}

/// Verify a password against a PHC string (safe/standard). `AUTHENTICATION_FAILED` = wrong password.
#[no_mangle]
pub unsafe extern "C" fn nextssl_pwhash_verify(
    alg: *const c_char,
    params: *const c_char,
    password: *const NextsslIn,
    phc: *const NextsslIn,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::pwhash_verify(Policy::Safe, alg, params, password, phc) }
}

/// Verify a password against a PHC string, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pwhash_verify(
    alg: *const c_char,
    params: *const c_char,
    password: *const NextsslIn,
    phc: *const NextsslIn,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::pwhash_verify(Policy::Any, alg, params, password, phc) }
}

/// Raw key derivation from a password (safe/standard): exactly `want` bytes.
#[no_mangle]
pub unsafe extern "C" fn nextssl_pwhash_derive(
    alg: *const c_char,
    params: *const c_char,
    password: *const NextsslIn,
    salt: *const NextsslIn,
    want: usize,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::pwhash_derive(Policy::Safe, alg, params, password, salt, want, out) }
}

/// Raw key derivation from a password, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pwhash_derive(
    alg: *const c_char,
    params: *const c_char,
    password: *const NextsslIn,
    salt: *const NextsslIn,
    want: usize,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::pwhash_derive(Policy::Any, alg, params, password, salt, want, out) }
}

// ---- AEAD, ciphers, modes ----------------------------------------------------------------------------

/// AEAD seal (safe/standard): writes `ciphertext || tag`. The caller owns nonce uniqueness.
#[no_mangle]
pub unsafe extern "C" fn nextssl_aead_seal(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    nonce: *const NextsslIn,
    aad: *const NextsslIn,
    pt: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::aead_seal(Policy::Safe, alg, params, key, nonce, aad, pt, out) }
}

/// AEAD seal, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_aead_seal(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    nonce: *const NextsslIn,
    aad: *const NextsslIn,
    pt: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::aead_seal(Policy::Any, alg, params, key, nonce, aad, pt, out) }
}

/// AEAD open of `ciphertext || tag` (safe/standard). A failed tag is `AUTHENTICATION_FAILED`
/// and releases no plaintext.
#[no_mangle]
pub unsafe extern "C" fn nextssl_aead_open(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    nonce: *const NextsslIn,
    aad: *const NextsslIn,
    ct: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::aead_open(Policy::Safe, alg, params, key, nonce, aad, ct, out) }
}

/// AEAD open, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_aead_open(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    nonce: *const NextsslIn,
    aad: *const NextsslIn,
    ct: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::aead_open(Policy::Any, alg, params, key, nonce, aad, ct, out) }
}

/// AEAD with a secret message number (CAESAR `nsec`, kind `aeadnsec`), safe/standard tiers.
/// `npub` is the public nonce; `nsec` must be exactly the length `nextssl_aeadnsec_nsec_len` reports.
/// The ciphertext carries the encrypted `nsec` and the tag.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn nextssl_aeadnsec_seal(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    npub: *const NextsslIn,
    nsec: *const NextsslIn,
    aad: *const NextsslIn,
    pt: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::aeadnsec_seal(Policy::Safe, alg, params, key, npub, nsec, aad, pt, out) }
}

/// `aeadnsec` seal, any tier.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn nextssl_root_aeadnsec_seal(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    npub: *const NextsslIn,
    nsec: *const NextsslIn,
    aad: *const NextsslIn,
    pt: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::aeadnsec_seal(Policy::Any, alg, params, key, npub, nsec, aad, pt, out) }
}

/// `aeadnsec` open (safe/standard): writes the plaintext to `pt` and the secret message number to
/// `nsec`. A failed tag is `AUTHENTICATION_FAILED` and releases neither.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn nextssl_aeadnsec_open(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    npub: *const NextsslIn,
    aad: *const NextsslIn,
    ct: *const NextsslIn,
    pt: *mut NextsslOut,
    nsec: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::aeadnsec_open(Policy::Safe, alg, params, key, npub, aad, ct, pt, nsec) }
}

/// `aeadnsec` open, any tier.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn nextssl_root_aeadnsec_open(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    npub: *const NextsslIn,
    aad: *const NextsslIn,
    ct: *const NextsslIn,
    pt: *mut NextsslOut,
    nsec: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::aeadnsec_open(Policy::Any, alg, params, key, npub, aad, ct, pt, nsec) }
}

/// The exact secret message number length of an `aeadnsec` algorithm (safe/standard), in `*len`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_aeadnsec_nsec_len(
    alg: *const c_char,
    params: *const c_char,
    len: *mut usize,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::aeadnsec_nsec_len(Policy::Safe, alg, params, len) }
}

/// The exact secret message number length of an `aeadnsec` algorithm, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_aeadnsec_nsec_len(
    alg: *const c_char,
    params: *const c_char,
    len: *mut usize,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::aeadnsec_nsec_len(Policy::Any, alg, params, len) }
}

/// Encrypt one block (safe/standard). `block` must be exactly the cipher's block size.
#[no_mangle]
pub unsafe extern "C" fn nextssl_blockcipher_encrypt(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    block: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::blockcipher(Policy::Safe, alg, params, key, block, out, false) }
}

/// Encrypt one block, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_blockcipher_encrypt(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    block: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::blockcipher(Policy::Any, alg, params, key, block, out, false) }
}

/// Decrypt one block (safe/standard).
#[no_mangle]
pub unsafe extern "C" fn nextssl_blockcipher_decrypt(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    block: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::blockcipher(Policy::Safe, alg, params, key, block, out, true) }
}

/// Decrypt one block, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_blockcipher_decrypt(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    block: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::blockcipher(Policy::Any, alg, params, key, block, out, true) }
}

/// XOR the keystream of a stream cipher into `data` (safe/standard). Encrypt and decrypt are the same call.
#[no_mangle]
pub unsafe extern "C" fn nextssl_stream_apply(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    nonce: *const NextsslIn,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::stream_apply(Policy::Safe, alg, params, key, nonce, data, out) }
}

/// Stream cipher, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_stream_apply(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    nonce: *const NextsslIn,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::stream_apply(Policy::Any, alg, params, key, nonce, data, out) }
}

/// Encrypt with a concrete block-cipher mode such as `aes-256-cbc` (safe/standard). `nonce` is
/// the IV or tweak, empty for modes that take none.
#[no_mangle]
pub unsafe extern "C" fn nextssl_blockmode_encrypt(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    nonce: *const NextsslIn,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::blockmode(Policy::Safe, alg, params, key, nonce, data, out, false) }
}

/// Block-cipher mode encrypt, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_blockmode_encrypt(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    nonce: *const NextsslIn,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::blockmode(Policy::Any, alg, params, key, nonce, data, out, false) }
}

/// Decrypt with a concrete block-cipher mode (safe/standard). Bad padding is an error; do not
/// expose that distinction on a network.
#[no_mangle]
pub unsafe extern "C" fn nextssl_blockmode_decrypt(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    nonce: *const NextsslIn,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::blockmode(Policy::Safe, alg, params, key, nonce, data, out, true) }
}

/// Block-cipher mode decrypt, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_blockmode_decrypt(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    nonce: *const NextsslIn,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::blockmode(Policy::Any, alg, params, key, nonce, data, out, true) }
}

/// Encrypt with a generic mode (`alg`) over the block cipher `cipher` (both safe/standard).
#[no_mangle]
pub unsafe extern "C" fn nextssl_mode_encrypt(
    alg: *const c_char,
    params: *const c_char,
    cipher: *const c_char,
    cipher_params: *const c_char,
    key: *const NextsslIn,
    iv: *const NextsslIn,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        imp::mode(
            Policy::Safe,
            alg,
            params,
            cipher,
            cipher_params,
            key,
            iv,
            data,
            out,
            false,
        )
    }
}

/// Generic mode over a block cipher, encrypt, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_mode_encrypt(
    alg: *const c_char,
    params: *const c_char,
    cipher: *const c_char,
    cipher_params: *const c_char,
    key: *const NextsslIn,
    iv: *const NextsslIn,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        imp::mode(
            Policy::Any,
            alg,
            params,
            cipher,
            cipher_params,
            key,
            iv,
            data,
            out,
            false,
        )
    }
}

/// Decrypt with a generic mode over a block cipher (safe/standard).
#[no_mangle]
pub unsafe extern "C" fn nextssl_mode_decrypt(
    alg: *const c_char,
    params: *const c_char,
    cipher: *const c_char,
    cipher_params: *const c_char,
    key: *const NextsslIn,
    iv: *const NextsslIn,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        imp::mode(
            Policy::Safe,
            alg,
            params,
            cipher,
            cipher_params,
            key,
            iv,
            data,
            out,
            true,
        )
    }
}

/// Generic mode over a block cipher, decrypt, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_mode_decrypt(
    alg: *const c_char,
    params: *const c_char,
    cipher: *const c_char,
    cipher_params: *const c_char,
    key: *const NextsslIn,
    iv: *const NextsslIn,
    data: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        imp::mode(
            Policy::Any,
            alg,
            params,
            cipher,
            cipher_params,
            key,
            iv,
            data,
            out,
            true,
        )
    }
}

// ---- randomness ------------------------------------------------------------------------------------------

/// Fill `out` with exactly `want` bytes (1..=16 MiB) from the entropy source `alg`
/// (for example `os-entropy`), safe/standard tiers.
#[no_mangle]
pub unsafe extern "C" fn nextssl_rng_fill(
    alg: *const c_char,
    params: *const c_char,
    want: usize,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::rng_fill(Policy::Safe, alg, params, want, out) }
}

/// Entropy source, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_rng_fill(
    alg: *const c_char,
    params: *const c_char,
    want: usize,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::rng_fill(Policy::Any, alg, params, want, out) }
}

/// Instantiate a DRBG (safe/standard). Entropy and nonce are caller-supplied (take them from
/// `nextssl_rng_fill`); `*handle` receives an opaque id (0 on error). Release it with `nextssl_drbg_free`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_drbg_new(
    alg: *const c_char,
    params: *const c_char,
    entropy: *const NextsslIn,
    nonce: *const NextsslIn,
    personalization: *const NextsslIn,
    handle: *mut u64,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        imp::drbg_new(
            Policy::Safe,
            alg,
            params,
            entropy,
            nonce,
            personalization,
            handle,
        )
    }
}

/// Instantiate a DRBG of any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_drbg_new(
    alg: *const c_char,
    params: *const c_char,
    entropy: *const NextsslIn,
    nonce: *const NextsslIn,
    personalization: *const NextsslIn,
    handle: *mut u64,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        imp::drbg_new(
            Policy::Any,
            alg,
            params,
            entropy,
            nonce,
            personalization,
            handle,
        )
    }
}

/// Generate exactly `want` bytes (1..=16 MiB, and within the DRBG's per-request limit) from a DRBG handle.
#[no_mangle]
pub unsafe extern "C" fn nextssl_drbg_generate(
    handle: u64,
    additional: *const NextsslIn,
    want: usize,
    out: *mut NextsslOut,
) -> i32 {
    let ad = i!(additional);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::drbg_generate(handle, ad, want)) }
}

/// Reseed a DRBG handle.
#[no_mangle]
pub unsafe extern "C" fn nextssl_drbg_reseed(
    handle: u64,
    entropy: *const NextsslIn,
    additional: *const NextsslIn,
) -> i32 {
    let (e, ad) = (i!(entropy), i!(additional));
    run_unit(|| ops::drbg_reseed(handle, e, ad))
}

/// Zeroize and release a DRBG handle. A second free is `NEXTSSL_ERR_BAD_HANDLE`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_drbg_free(handle: u64) -> i32 {
    run_unit(|| ops::drbg_free(handle))
}

// ---- streams: incremental hash / XOF / MAC (init / update / final) --------------------------------

/// Open an incremental hash (safe/standard). `*handle` receives the stream (0 on error); feed it
/// with `nextssl_ctx_update` and close it with `nextssl_ctx_final` or `nextssl_ctx_free`.
/// `NEXTSSL_ERR_UNSUPPORTED` when this algorithm has no incremental path yet (use the one-shot call).
/// A handle must not be used from two threads at once.
#[no_mangle]
pub unsafe extern "C" fn nextssl_hash_start(
    alg: *const c_char,
    params: *const c_char,
    handle: *mut u64,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::stream_start(handle, || ops::hash_start(Policy::Safe, a, p)) }
}

/// Open an incremental hash of any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_hash_start(
    alg: *const c_char,
    params: *const c_char,
    handle: *mut u64,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::stream_start(handle, || ops::hash_start(Policy::Any, a, p)) }
}

/// Open an incremental XOF (safe/standard); the output length is chosen at `nextssl_ctx_final`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_xof_start(
    alg: *const c_char,
    params: *const c_char,
    handle: *mut u64,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::stream_start(handle, || ops::xof_start(Policy::Safe, a, p)) }
}

/// Open an incremental XOF of any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_xof_start(
    alg: *const c_char,
    params: *const c_char,
    handle: *mut u64,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::stream_start(handle, || ops::xof_start(Policy::Any, a, p)) }
}

/// Open an incremental MAC under `key` (safe/standard). `tag_len` 0 selects the longest declared
/// tag; any other value must be declared. The tag length is fixed here; close the stream with
/// `nextssl_ctx_final` (returns the tag) or `nextssl_ctx_verify` (constant-time check).
#[no_mangle]
pub unsafe extern "C" fn nextssl_mac_start(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    tag_len: usize,
    handle: *mut u64,
) -> i32 {
    let (a, p, k) = (n!(alg), t!(params), i!(key));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::stream_start(handle, || ops::mac_start(Policy::Safe, a, p, k, tag_len)) }
}

/// Open an incremental MAC of any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_mac_start(
    alg: *const c_char,
    params: *const c_char,
    key: *const NextsslIn,
    tag_len: usize,
    handle: *mut u64,
) -> i32 {
    let (a, p, k) = (n!(alg), t!(params), i!(key));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::stream_start(handle, || ops::mac_start(Policy::Any, a, p, k, tag_len)) }
}

/// Feed `data` (up to 256 MiB per call) into a stream. An input-length error leaves the stream
/// valid; an algorithm error ends it (the handle becomes invalid).
#[no_mangle]
pub unsafe extern "C" fn nextssl_ctx_update(handle: u64, data: *const NextsslIn) -> i32 {
    let d = i!(data);
    run_unit(|| ops::stream_update(handle, d))
}

/// Close a stream and write its result into `out`. `want` 0 (or the fixed length) for a hash or
/// MAC; for an XOF the number of bytes wanted (1..=16 MiB). When `out` is too small nothing is
/// consumed: `out->len` gets the needed size, the result is `NEXTSSL_ERR_BAD_OUTPUT_LEN` and the
/// stream stays open, so the call can be repeated with a bigger buffer. Otherwise the handle is
/// released, on success and on error.
#[no_mangle]
pub unsafe extern "C" fn nextssl_ctx_final(handle: u64, want: usize, out: *mut NextsslOut) -> i32 {
    let n = tr!(ops::stream_out_len(handle, want).map_err(|e| e.code()));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    tr!(unsafe { reserve(out, n) });
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::stream_final(handle, want)) }
}

/// Close a MAC stream with a constant-time check of `tag` (its length must be the one fixed at
/// start). `NEXTSSL_OK` = valid, `AUTHENTICATION_FAILED` = wrong tag. A wrong tag length or a
/// non-MAC stream leaves the stream open; otherwise the handle is released.
#[no_mangle]
pub unsafe extern "C" fn nextssl_ctx_verify(handle: u64, tag: *const NextsslIn) -> i32 {
    let tg = i!(tag);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[], || ops::stream_verify(handle, tg)) }
}

/// Release a stream without a result (its state is dropped and wiped where the upstream allows).
/// A second free is `NEXTSSL_ERR_BAD_HANDLE`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_ctx_free(handle: u64) -> i32 {
    run_unit(|| ops::stream_free(handle))
}

// ---- key containers: SubjectPublicKeyInfo / PKCS#8 as DER or PEM (OpenSSL compatible) -------------

/// Wrap a raw key in its standard container (safe/standard). `which` 0 = public key
/// (SubjectPublicKeyInfo), 1 = private key (PKCS#8 v1); `format` 0 = DER, 1 = PEM. Supported:
/// ML-KEM, ML-DSA, SLH-DSA, Ed25519, Ed448, X25519, X448 (others: `NEXTSSL_ERR_UNSUPPORTED`).
/// The output is byte-identical to OpenSSL 3.5 for the same key and form.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_key_export(
    alg: *const c_char,
    which: u32,
    key: *const NextsslIn,
    format: u32,
    out: *mut NextsslOut,
) -> i32 {
    let (a, k) = (n!(alg), i!(key));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        run(&[out], || {
            ops::key_export(Policy::Safe, a, which, k, format)
        })
    }
}

/// Wrap a raw key in its standard container, any tier.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_key_export(
    alg: *const c_char,
    which: u32,
    key: *const NextsslIn,
    format: u32,
    out: *mut NextsslOut,
) -> i32 {
    let (a, k) = (n!(alg), i!(key));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::key_export(Policy::Any, a, which, k, format)) }
}

/// Read a standard key container, DER or PEM (safe/standard). `which` 0 = public, 1 = private.
/// `alg` receives the algorithm id (from the OID, no terminating NUL), `key` the raw key in
/// NextSSL's form (ML-DSA: 32-byte seed; ML-KEM: expanded key). OpenSSL's default "seed and
/// expanded key" form is accepted and checked for consistency.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_key_import(
    data: *const NextsslIn,
    which: u32,
    alg: *mut NextsslOut,
    key: *mut NextsslOut,
) -> i32 {
    let d = i!(data);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[alg, key], || ops::key_import(Policy::Safe, which, d)) }
}

/// Read a standard key container, any tier.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_key_import(
    data: *const NextsslIn,
    which: u32,
    alg: *mut NextsslOut,
    key: *mut NextsslOut,
) -> i32 {
    let d = i!(data);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[alg, key], || ops::key_import(Policy::Any, which, d)) }
}

// ---- KEM, key exchange, signatures -------------------------------------------------------------------------

/// KEM key pair (safe/standard) from the OS entropy source: `pk` and `sk`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_kem_keygen(
    alg: *const c_char,
    params: *const c_char,
    pk: *mut NextsslOut,
    sk: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::keygen2(|| ops::kem_keygen(Policy::Safe, a, p), pk, sk) }
}

/// KEM key pair, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_kem_keygen(
    alg: *const c_char,
    params: *const c_char,
    pk: *mut NextsslOut,
    sk: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::keygen2(|| ops::kem_keygen(Policy::Any, a, p), pk, sk) }
}

/// KEM encapsulation (safe/standard): `ct` goes to the peer, `ss` is the shared secret.
#[no_mangle]
pub unsafe extern "C" fn nextssl_kem_encaps(
    alg: *const c_char,
    params: *const c_char,
    pk: *const NextsslIn,
    ct: *mut NextsslOut,
    ss: *mut NextsslOut,
) -> i32 {
    let (a, p, k) = (n!(alg), t!(params), i!(pk));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[ct, ss], || ops::kem_encaps(Policy::Safe, a, p, k)) }
}

/// KEM encapsulation, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_kem_encaps(
    alg: *const c_char,
    params: *const c_char,
    pk: *const NextsslIn,
    ct: *mut NextsslOut,
    ss: *mut NextsslOut,
) -> i32 {
    let (a, p, k) = (n!(alg), t!(params), i!(pk));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[ct, ss], || ops::kem_encaps(Policy::Any, a, p, k)) }
}

/// KEM decapsulation (safe/standard). Wrong lengths are errors; an invalid ciphertext follows
/// the scheme (ML-KEM returns a pseudorandom secret by implicit rejection).
#[no_mangle]
pub unsafe extern "C" fn nextssl_kem_decaps(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    ct: *const NextsslIn,
    ss: *mut NextsslOut,
) -> i32 {
    let (a, p, k, c) = (n!(alg), t!(params), i!(sk), i!(ct));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[ss], || ops::kem_decaps(Policy::Safe, a, p, k, c)) }
}

/// KEM decapsulation, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_kem_decaps(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    ct: *const NextsslIn,
    ss: *mut NextsslOut,
) -> i32 {
    let (a, p, k, c) = (n!(alg), t!(params), i!(sk), i!(ct));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[ss], || ops::kem_decaps(Policy::Any, a, p, k, c)) }
}

/// Key-exchange key pair (X25519, ECDH, ...), safe/standard.
#[no_mangle]
pub unsafe extern "C" fn nextssl_kex_keygen(
    alg: *const c_char,
    params: *const c_char,
    pk: *mut NextsslOut,
    sk: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::keygen2(|| ops::kex_keygen(Policy::Safe, a, p), pk, sk) }
}

/// Key-exchange key pair, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_kex_keygen(
    alg: *const c_char,
    params: *const c_char,
    pk: *mut NextsslOut,
    sk: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::keygen2(|| ops::kex_keygen(Policy::Any, a, p), pk, sk) }
}

/// Shared secret from our private key and the peer's public key (safe/standard). The raw
/// secret is not hashed; feed it to a KDF.
#[no_mangle]
pub unsafe extern "C" fn nextssl_kex_agree(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    peer_pk: *const NextsslIn,
    ss: *mut NextsslOut,
) -> i32 {
    let (a, p, k, c) = (n!(alg), t!(params), i!(sk), i!(peer_pk));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[ss], || ops::kex_agree(Policy::Safe, a, p, k, c)) }
}

/// Key agreement, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_kex_agree(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    peer_pk: *const NextsslIn,
    ss: *mut NextsslOut,
) -> i32 {
    let (a, p, k, c) = (n!(alg), t!(params), i!(sk), i!(peer_pk));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[ss], || ops::kex_agree(Policy::Any, a, p, k, c)) }
}

/// Signature key pair (safe/standard).
#[no_mangle]
pub unsafe extern "C" fn nextssl_sign_keygen(
    alg: *const c_char,
    params: *const c_char,
    pk: *mut NextsslOut,
    sk: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::keygen2(|| ops::sign_keygen(Policy::Safe, a, p), pk, sk) }
}

/// Signature key pair, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_sign_keygen(
    alg: *const c_char,
    params: *const c_char,
    pk: *mut NextsslOut,
    sk: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::keygen2(|| ops::sign_keygen(Policy::Any, a, p), pk, sk) }
}

/// Detached signature over `msg` (safe/standard). `ctx` is the domain-separation context; a
/// non-empty one on an algorithm without contexts is an error.
#[no_mangle]
pub unsafe extern "C" fn nextssl_sign_detached(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    msg: *const NextsslIn,
    ctx: *const NextsslIn,
    sig: *mut NextsslOut,
) -> i32 {
    let (a, p, k, m, c) = (n!(alg), t!(params), i!(sk), i!(msg), i!(ctx));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[sig], || ops::sign_detached(Policy::Safe, a, p, k, m, c)) }
}

/// Detached signature, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_sign_detached(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    msg: *const NextsslIn,
    ctx: *const NextsslIn,
    sig: *mut NextsslOut,
) -> i32 {
    let (a, p, k, m, c) = (n!(alg), t!(params), i!(sk), i!(msg), i!(ctx));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[sig], || ops::sign_detached(Policy::Any, a, p, k, m, c)) }
}

/// Prepare a private key for many signatures (safe/standard). `*handle` receives the prepared key
/// (0 on error); sign with `nextssl_signer_sign` and release with `nextssl_signer_free`. The
/// algorithm derives what it needs from `sk` once (EdDSA: its public key); a public key is never
/// passed in. A handle may be used from several threads at once.
#[no_mangle]
pub unsafe extern "C" fn nextssl_signer_new(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    handle: *mut u64,
) -> i32 {
    let (a, p, k) = (n!(alg), t!(params), i!(sk));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::stream_start(handle, || ops::signer_new(Policy::Safe, a, p, k)) }
}

/// Prepare a private key for many signatures, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_signer_new(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    handle: *mut u64,
) -> i32 {
    let (a, p, k) = (n!(alg), t!(params), i!(sk));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::stream_start(handle, || ops::signer_new(Policy::Any, a, p, k)) }
}

/// Detached signature over `msg` with a prepared key; same result as `nextssl_sign_detached` with
/// the key's `sk`. The handle stays open.
#[no_mangle]
pub unsafe extern "C" fn nextssl_signer_sign(
    handle: u64,
    msg: *const NextsslIn,
    ctx: *const NextsslIn,
    sig: *mut NextsslOut,
) -> i32 {
    let (m, c) = (i!(msg), i!(ctx));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[sig], || ops::signer_sign(handle, m, c)) }
}

/// Release a prepared signing key (its key material is wiped). A second free is
/// `NEXTSSL_ERR_BAD_HANDLE`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_signer_free(handle: u64) -> i32 {
    run_unit(|| ops::signer_free(handle))
}

/// Verify a detached signature (safe/standard). `NEXTSSL_OK` = valid; `AUTHENTICATION_FAILED`
/// = does not verify; any other code = malformed input. Treat every non-zero code as rejection.
#[no_mangle]
pub unsafe extern "C" fn nextssl_verify_detached(
    alg: *const c_char,
    params: *const c_char,
    pk: *const NextsslIn,
    msg: *const NextsslIn,
    ctx: *const NextsslIn,
    sig: *const NextsslIn,
) -> i32 {
    let (a, p, k, m, c, s) = (n!(alg), t!(params), i!(pk), i!(msg), i!(ctx), i!(sig));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[], || ops::verify_detached(Policy::Safe, a, p, k, m, c, s)) }
}

/// Verify a detached signature, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_verify_detached(
    alg: *const c_char,
    params: *const c_char,
    pk: *const NextsslIn,
    msg: *const NextsslIn,
    ctx: *const NextsslIn,
    sig: *const NextsslIn,
) -> i32 {
    let (a, p, k, m, c, s) = (n!(alg), t!(params), i!(pk), i!(msg), i!(ctx), i!(sig));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[], || ops::verify_detached(Policy::Any, a, p, k, m, c, s)) }
}

/// Proof of work solver (safe/standard): at most `max_work` attempts, then `WORK_LIMIT`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_pow_solve(
    alg: *const c_char,
    params: *const c_char,
    challenge: *const NextsslIn,
    difficulty: u32,
    max_work: u64,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        imp::pow_solve(
            Policy::Safe,
            alg,
            params,
            challenge,
            difficulty,
            max_work,
            out,
        )
    }
}

/// Proof of work solver, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pow_solve(
    alg: *const c_char,
    params: *const c_char,
    challenge: *const NextsslIn,
    difficulty: u32,
    max_work: u64,
    out: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        imp::pow_solve(
            Policy::Any,
            alg,
            params,
            challenge,
            difficulty,
            max_work,
            out,
        )
    }
}

/// Verify a proof of work (safe/standard). `AUTHENTICATION_FAILED` = solution does not meet the difficulty.
#[no_mangle]
pub unsafe extern "C" fn nextssl_pow_verify(
    alg: *const c_char,
    params: *const c_char,
    challenge: *const NextsslIn,
    solution: *const NextsslIn,
    difficulty: u32,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::pow_verify(Policy::Safe, alg, params, challenge, solution, difficulty) }
}

/// Verify a proof of work, any tier.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pow_verify(
    alg: *const c_char,
    params: *const c_char,
    challenge: *const NextsslIn,
    solution: *const NextsslIn,
    difficulty: u32,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::pow_verify(Policy::Any, alg, params, challenge, solution, difficulty) }
}

// ---- root-only kinds ---------------------------------------------------------------------------------------------

/// Public-key encryption key pair (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pke_keygen(
    alg: *const c_char,
    params: *const c_char,
    pk: *mut NextsslOut,
    sk: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::keygen2(|| ops::pke_keygen(a, p), pk, sk) }
}

/// Public-key encryption of `pt` to `pk`, bound to `label` (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pke_encrypt(
    alg: *const c_char,
    params: *const c_char,
    pk: *const NextsslIn,
    pt: *const NextsslIn,
    label: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p, k, m, l) = (n!(alg), t!(params), i!(pk), i!(pt), i!(label));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::pke_encrypt(a, p, k, m, l)) }
}

/// Public-key decryption (root only). Every failure is the same `AUTHENTICATION_FAILED`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pke_decrypt(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    ct: *const NextsslIn,
    label: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p, k, c, l) = (n!(alg), t!(params), i!(sk), i!(ct), i!(label));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::pke_decrypt(a, p, k, c, l)) }
}

/// Stateful hash-based signature key pair (root only): `pk` and the serialized secret `state`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_stateful_keygen(
    alg: *const c_char,
    params: *const c_char,
    pk: *mut NextsslOut,
    state: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::keygen2(|| ops::stateful_keygen(a, p), pk, state) }
}

/// Stateful signature (root only). Writes the signature and the advanced `new_state`. The
/// caller MUST persist `new_state` and discard the old state before releasing the signature;
/// signing again from an old state reuses a one-time key and breaks the scheme.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_stateful_sign(
    alg: *const c_char,
    params: *const c_char,
    state: *const NextsslIn,
    msg: *const NextsslIn,
    sig: *mut NextsslOut,
    new_state: *mut NextsslOut,
) -> i32 {
    let (a, p, s, m) = (n!(alg), t!(params), i!(state), i!(msg));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[sig, new_state], || ops::stateful_sign(a, p, s, m)) }
}

/// Stateful signature with the signature held back (root only, recommended over
/// `nextssl_root_stateful_sign`). Writes only the advanced `new_state` and a `*handle`. Store
/// `new_state` durably first, then release the signature with `nextssl_ctx_final(handle, 0, sig)`
/// (or drop it with `nextssl_ctx_free`). On any error `*handle` is 0 and no signature exists, so
/// retrying from the old state cannot release two signatures for one one-time key.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_stateful_sign_sealed(
    alg: *const c_char,
    params: *const c_char,
    state: *const NextsslIn,
    msg: *const NextsslIn,
    new_state: *mut NextsslOut,
    handle: *mut u64,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    if !unsafe { put(handle, 0) } {
        return NEXTSSL_ERR_NULL_POINTER;
    }
    let (a, p, s, m) = (n!(alg), t!(params), i!(state), i!(msg));
    let mut h = 0u64;
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    let rc = unsafe {
        run(&[new_state], || {
            let (id, ns) = ops::stateful_sign_sealed(a, p, s, m)?;
            h = id;
            Ok(vec![ns])
        })
    };
    if rc == NEXTSSL_OK {
        // SAFETY: `handle` was checked non-null and written above under the caller's contract.
        unsafe { put(handle, h) };
    } else if h != 0 {
        // The caller did not get the new state: the sealed signature must never be released.
        let _ = handles::remove(h);
    }
    rc
}

/// Verify a stateful signature (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_stateful_verify(
    alg: *const c_char,
    params: *const c_char,
    pk: *const NextsslIn,
    msg: *const NextsslIn,
    sig: *const NextsslIn,
) -> i32 {
    let (a, p, k, m, s) = (n!(alg), t!(params), i!(pk), i!(msg), i!(sig));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[], || ops::stateful_verify(a, p, k, m, s)) }
}

/// Signatures left in a serialized key state, and the key's lifetime total (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_stateful_remaining(
    alg: *const c_char,
    params: *const c_char,
    state: *const NextsslIn,
    remaining: *mut u64,
    max_signatures: *mut u64,
) -> i32 {
    if remaining.is_null() || max_signatures.is_null() {
        return NEXTSSL_ERR_NULL_POINTER;
    }
    let (a, p, s) = (n!(alg), t!(params), i!(state));
    run_unit(|| {
        let (r, m) = ops::stateful_remaining(a, p, s)?;
        // SAFETY: both pointers were checked non-null and are writable per the contract.
        unsafe {
            put(remaining, r);
            put(max_signatures, m);
        }
        Ok(())
    })
}

/// Zero-knowledge setup (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_zk_setup(
    alg: *const c_char,
    params: *const c_char,
    setup_params: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p, s) = (n!(alg), t!(params), i!(setup_params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::zk_setup(a, p, s)) }
}

/// Zero-knowledge proof (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_zk_prove(
    alg: *const c_char,
    params: *const c_char,
    setup: *const NextsslIn,
    statement: *const NextsslIn,
    witness: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p, s, st, w) = (n!(alg), t!(params), i!(setup), i!(statement), i!(witness));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::zk_prove(a, p, s, st, w)) }
}

/// Zero-knowledge verification (root only). `AUTHENTICATION_FAILED` = proof does not verify.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_zk_verify(
    alg: *const c_char,
    params: *const c_char,
    setup: *const NextsslIn,
    statement: *const NextsslIn,
    proof: *const NextsslIn,
) -> i32 {
    let (a, p, s, st, pr) = (n!(alg), t!(params), i!(setup), i!(statement), i!(proof));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[], || ops::zk_verify(a, p, s, st, pr)) }
}

/// Seeded non-cryptographic pseudo-random generator (root only): exactly `want` bytes
/// (1..=16 MiB) from `seed`. NOT a secure random source: never use it for keys or nonces.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_prng(
    alg: *const c_char,
    params: *const c_char,
    seed: *const NextsslIn,
    want: usize,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p, s) = (n!(alg), t!(params), i!(seed));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::prng(a, p, s, want)) }
}

/// RFC 9380 `hash_to_curve` (root only): SEC1 compressed point; `dst` is 1..=255 bytes.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_h2c_hash(
    alg: *const c_char,
    params: *const c_char,
    msg: *const NextsslIn,
    dst: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    let msg_ = i!(msg);
    let dst_ = i!(dst);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::h2c_hash(a, p, msg_, dst_)) }
}

/// RFC 9380 `encode_to_curve` (root only): SEC1 compressed point; `dst` is 1..=255 bytes.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_h2c_encode(
    alg: *const c_char,
    params: *const c_char,
    msg: *const NextsslIn,
    dst: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    let msg_ = i!(msg);
    let dst_ = i!(dst);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::h2c_encode(a, p, msg_, dst_)) }
}

/// Oblivious PRF client blinding (root only): secret `state` and `blinded` element.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_oprf_blind(
    alg: *const c_char,
    params: *const c_char,
    input: *const NextsslIn,
    state: *mut NextsslOut,
    blinded: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    let input_ = i!(input);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[state, blinded], || ops::oprf_blind(a, p, input_)) }
}

/// Oblivious PRF server evaluation (root only): `evaluated` element and `proof` (empty in base mode).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_oprf_evaluate(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    blinded: *const NextsslIn,
    info: *const NextsslIn,
    evaluated: *mut NextsslOut,
    proof: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    let sk_ = i!(sk);
    let blinded_ = i!(blinded);
    let info_ = i!(info);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        run(&[evaluated, proof], || {
            ops::oprf_evaluate(a, p, sk_, blinded_, info_)
        })
    }
}

/// Oblivious PRF client finalisation (root only). A proof that does not verify is `AUTHENTICATION_FAILED`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_oprf_finalize(
    alg: *const c_char,
    params: *const c_char,
    state: *const NextsslIn,
    input: *const NextsslIn,
    evaluated: *const NextsslIn,
    proof: *const NextsslIn,
    pk: *const NextsslIn,
    info: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    let state_ = i!(state);
    let input_ = i!(input);
    let evaluated_ = i!(evaluated);
    let proof_ = i!(proof);
    let pk_ = i!(pk);
    let info_ = i!(info);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        run(&[out], || {
            ops::oprf_finalize(a, p, state_, input_, evaluated_, proof_, pk_, info_)
        })
    }
}

/// Oblivious PRF key pair (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_oprf_keygen(
    alg: *const c_char,
    params: *const c_char,
    pk: *mut NextsslOut,
    sk: *mut NextsslOut,
) -> i32 {
    let (a, p) = (n!(alg), t!(params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { imp::keygen2(|| ops::oprf_keygen(a, p), pk, sk) }
}

/// Verifiable delay function evaluation (root only): `output` and `proof`.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_vdf_eval(
    alg: *const c_char,
    params: *const c_char,
    challenge: *const NextsslIn,
    t: u64,
    output: *mut NextsslOut,
    proof: *mut NextsslOut,
) -> i32 {
    let (a, p, c) = (n!(alg), t!(params), i!(challenge));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[output, proof], || ops::vdf_eval(a, p, c, t)) }
}

/// Verifiable delay function verification (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_vdf_verify(
    alg: *const c_char,
    params: *const c_char,
    challenge: *const NextsslIn,
    t: u64,
    output: *const NextsslIn,
    proof: *const NextsslIn,
) -> i32 {
    let (a, p, c, o, pr) = (n!(alg), t!(params), i!(challenge), i!(output), i!(proof));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[], || ops::vdf_verify(a, p, c, t, o, pr)) }
}

/// Homomorphic encryption key set (root only): secret, public and evaluation keys.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_he_keygen(
    alg: *const c_char,
    params: *const c_char,
    he_params: *const NextsslIn,
    sk: *mut NextsslOut,
    pk: *mut NextsslOut,
    evk: *mut NextsslOut,
) -> i32 {
    let (a, p, h) = (n!(alg), t!(params), i!(he_params));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[sk, pk, evk], || ops::he_keygen(a, p, h)) }
}

/// Homomorphic encryption (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_he_encrypt(
    alg: *const c_char,
    params: *const c_char,
    pk: *const NextsslIn,
    pt: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p, k, m) = (n!(alg), t!(params), i!(pk), i!(pt));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::he_encrypt(a, p, k, m)) }
}

/// Homomorphic decryption (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_he_decrypt(
    alg: *const c_char,
    params: *const c_char,
    sk: *const NextsslIn,
    ct: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p, k, c) = (n!(alg), t!(params), i!(sk), i!(ct));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::he_decrypt(a, p, k, c)) }
}

/// Homomorphic evaluation (root only). `op` is `add`, `sub`, `mul`, `neg`, `and`, `or`, `xor`
/// or `not`; `cts` is a packed list (`u32` little-endian length, then bytes, repeated).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_he_eval(
    alg: *const c_char,
    params: *const c_char,
    op: *const c_char,
    cts: *const NextsslIn,
    evk: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p, o, c, k) = (n!(alg), t!(params), n!(op), i!(cts), i!(evk));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::he_eval(a, p, o, c, k)) }
}

/// Split a secret into `n` shares, any `t` of which reconstruct it (root only). `out` receives
/// the shares as a packed list (`u32` little-endian length, then bytes, repeated).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_threshold_split(
    alg: *const c_char,
    params: *const c_char,
    secret: *const NextsslIn,
    t: usize,
    n: usize,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p, s) = (n!(alg), t!(params), i!(secret));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::threshold_split(a, p, s, t, n)) }
}

/// Reconstruct a secret from a packed list of shares (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_threshold_combine(
    alg: *const c_char,
    params: *const c_char,
    shares: *const NextsslIn,
    out: *mut NextsslOut,
) -> i32 {
    let (a, p, s) = (n!(alg), t!(params), i!(shares));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || ops::threshold_combine(a, p, s)) }
}

/// Start a PAKE (root only). `role` 0 = initiator, 1 = responder. `*handle` receives the session
/// (0 on error); `msg` receives the first message (empty when this role waits for the peer).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pake_start(
    alg: *const c_char,
    params: *const c_char,
    role: u32,
    password: *const NextsslIn,
    context: *const NextsslIn,
    handle: *mut u64,
    msg: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    if !unsafe { put(handle, 0) } {
        return NEXTSSL_ERR_NULL_POINTER;
    }
    let (a, p, w, c) = (n!(alg), t!(params), i!(password), i!(context));
    let mut h = 0u64;
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    let rc = unsafe {
        run(&[msg], || {
            let (id, m) = ops::pake_start(a, p, role, w, c)?;
            h = id;
            Ok(vec![m])
        })
    };
    if rc != NEXTSSL_OK {
        if h != 0 {
            let _ = handles::remove(h);
        }
        return rc;
    }
    // SAFETY: `handle` was checked non-null above.
    unsafe { put(handle, h) };
    rc
}

/// One PAKE step (root only). `msg_out` is the message for the peer; `ss` is empty until
/// `*done` is 1, when it holds the shared secret and the session is closed. A step consumes the
/// session: once the step has run, any error (including `BAD_OUTPUT_LEN`) leaves the handle
/// invalid; an argument error found before the step (null pointer, bad buffer) leaves it valid.
/// Use buffers of at least 64 KiB, or retry from `nextssl_root_pake_start` with the size the
/// error reports.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pake_step(
    handle: u64,
    msg_in: *const NextsslIn,
    msg_out: *mut NextsslOut,
    ss: *mut NextsslOut,
    done: *mut u32,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    if !unsafe { put(done, 0) } {
        return NEXTSSL_ERR_NULL_POINTER;
    }
    let m = i!(msg_in);
    let mut fin = false;
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    let rc = unsafe {
        run(&[msg_out, ss], || {
            let (d, outs) = ops::pake_step(handle, m)?;
            fin = d;
            Ok(outs)
        })
    };
    if rc == NEXTSSL_ERR_BAD_OUTPUT_LEN {
        // The step already ran; its result was not delivered, so the session cannot continue.
        let _ = handles::remove(handle);
    }
    if rc == NEXTSSL_OK {
        // SAFETY: `done` was checked non-null above.
        unsafe { put(done, u32::from(fin)) };
    }
    rc
}

/// Release a PAKE or threshold session (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_pake_free(handle: u64) -> i32 {
    run_unit(|| ops::session_free(handle))
}

/// Start a threshold session for one party (root only): `op` 0 = distributed key generation,
/// 1 = signing (`input` is then the message or the party's key share, per the scheme).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_threshold_start(
    alg: *const c_char,
    params: *const c_char,
    op: u32,
    party: u16,
    t: u16,
    n: u16,
    input: *const NextsslIn,
    handle: *mut u64,
    msg: *mut NextsslOut,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    if !unsafe { put(handle, 0) } {
        return NEXTSSL_ERR_NULL_POINTER;
    }
    let (a, p, inp) = (n!(alg), t!(params), i!(input));
    let mut h = 0u64;
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    let rc = unsafe {
        run(&[msg], || {
            let (id, m) = ops::threshold_start(a, p, op, party, t, n, inp)?;
            h = id;
            Ok(vec![m])
        })
    };
    if rc != NEXTSSL_OK {
        if h != 0 {
            let _ = handles::remove(h);
        }
        return rc;
    }
    // SAFETY: `handle` was checked non-null above.
    unsafe { put(handle, h) };
    rc
}

/// One threshold step (root only); same rules as `nextssl_root_pake_step`. `output` (key share
/// or signature) is empty until `*done` is 1.
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_threshold_step(
    handle: u64,
    msg_in: *const NextsslIn,
    msg_out: *mut NextsslOut,
    output: *mut NextsslOut,
    done: *mut u32,
) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    if !unsafe { put(done, 0) } {
        return NEXTSSL_ERR_NULL_POINTER;
    }
    let m = i!(msg_in);
    let mut fin = false;
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    let rc = unsafe {
        run(&[msg_out, output], || {
            let (d, outs) = ops::threshold_step(handle, m)?;
            fin = d;
            Ok(outs)
        })
    };
    if rc == NEXTSSL_ERR_BAD_OUTPUT_LEN {
        let _ = handles::remove(handle);
    }
    if rc == NEXTSSL_OK {
        // SAFETY: `done` was checked non-null above.
        unsafe { put(done, u32::from(fin)) };
    }
    rc
}

/// Release a threshold session (root only).
#[no_mangle]
pub unsafe extern "C" fn nextssl_root_threshold_free(handle: u64) -> i32 {
    run_unit(|| ops::session_free(handle))
}

// ---- discovery and helpers -----------------------------------------------------------------------------------------

/// All algorithms as JSON: `{"abi_version":N,"algorithms":[{...}]}`. Each entry has `id`, `kind`,
/// `category`, `family`, `aliases`, `tier`, `status`, `standards`, `license`, `copyleft`,
/// `c_backed`, `safe_api`, `root_only_kind`, `cose_alg`, `oid`, `sizes`, `params` and `ops`.
/// `kind` is null or empty for all kinds, or one kind name (`hash`, `aead`, `kem`, ...).
#[no_mangle]
pub unsafe extern "C" fn nextssl_algorithms_json(kind: *const c_char, out: *mut NextsslOut) -> i32 {
    let k = t!(kind);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || Ok(vec![json::list(k)?.into_bytes().into()])) }
}

/// One algorithm (by id or alias) as a JSON object (same fields as `nextssl_algorithms_json`).
#[no_mangle]
pub unsafe extern "C" fn nextssl_algorithm_info_json(
    alg: *const c_char,
    out: *mut NextsslOut,
) -> i32 {
    let a = n!(alg);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || Ok(vec![json::info(a)?.into_bytes().into()])) }
}

/// Id of the algorithm this library's profile recommends for `role`: `hash`, `aead`, `kem`, `sign` or `pwhash`.
/// The choice may change in a later release; store the id (or a label) next to the data it was used for.
#[no_mangle]
pub unsafe extern "C" fn nextssl_default_algorithm(
    role: *const c_char,
    out: *mut NextsslOut,
) -> i32 {
    let r = n!(role);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe {
        run(&[out], || {
            Ok(vec![label::default_algorithm(r)?
                .as_bytes()
                .to_vec()
                .into()])
        })
    }
}

/// Static, NUL-terminated English message for an error code (never null).
#[no_mangle]
pub extern "C" fn nextssl_error_message(code: i32) -> *const c_char {
    crate::error_message(code).as_ptr().cast()
}

/// Version of this C ABI (bumped on any incompatible change).
#[no_mangle]
pub extern "C" fn nextssl_abi_version() -> u32 {
    crate::NEXTSSL_ABI_VERSION
}

/// Allocate `size` zeroed bytes in the library's memory (for WebAssembly hosts). Returns null
/// for 0, for more than 256 MiB, or on failure. Release with `nextssl_buf_free` and the same size.
#[no_mangle]
pub extern "C" fn nextssl_buf_alloc(size: usize) -> *mut u8 {
    buf_alloc(size)
}

/// Wipe and release a buffer from `nextssl_buf_alloc`. `ptr` may be null.
#[no_mangle]
pub unsafe extern "C" fn nextssl_buf_free(ptr: *mut u8, size: usize) {
    // SAFETY: forwarded under the contract of this function.
    unsafe { buf_free(ptr, size) }
}

// ---- TLS 1.3 (CommonSSL / TinySSL profiles) ----------------------------------------------------
//
// Sans-I/O connections: the caller moves bytes between its socket and the connection
// (`nextssl_tls_push` what arrived, `nextssl_tls_pull` what to send) and plaintext with
// `nextssl_tls_write` / `nextssl_tls_read`; `nextssl_tls_state` says what to do next. Nothing here
// blocks or touches a socket. Pull and read fill up to `out.cap` and set `out.len`; bytes that do not
// fit stay queued for the next call (never truncated). Protocol failures are
// `NEXTSSL_ERR_PROTOCOL_ABORTED`; the reason is in `nextssl_tls_info_json`.

/// Writes 0 to `handle`, runs `make`, then writes the new handle.
#[cfg(not(feature = "one-table"))]
unsafe fn tls_new(handle: *mut u64, make: impl FnOnce() -> Result<u64, ops::Fail>) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on the calling function.
    if !unsafe { put(handle, 0) } {
        return NEXTSSL_ERR_NULL_POINTER;
    }
    run_unit(|| {
        let h = make()?;
        // SAFETY: `handle` was checked non-null and written above under the caller's contract.
        unsafe { put(handle, h) };
        Ok(())
    })
}

/// Writes 0 to `count`, runs `f`, then writes its count.
#[cfg(not(feature = "one-table"))]
unsafe fn tls_count(count: *mut usize, f: impl FnOnce() -> Result<usize, ops::Fail>) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on the calling function.
    if !unsafe { put(count, 0) } {
        return NEXTSSL_ERR_NULL_POINTER;
    }
    run_unit(|| {
        let n = f()?;
        // SAFETY: `count` was checked non-null and written above under the caller's contract.
        unsafe { put(count, n) };
        Ok(())
    })
}

/// New TLS 1.3 client configuration. `profile`: "commonssl", "commonssl-strict" or "tinyssl" (the
/// product's algorithms: post-quantum key exchange, ML-DSA certificates). `roots_pem`: the trusted CA
/// certificates, PEM. Share one configuration between connections; free it with
/// `nextssl_tls_config_free`.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_tls_client_config_new(
    profile: *const c_char,
    roots_pem: *const NextsslIn,
    handle: *mut u64,
) -> i32 {
    let (p, r) = (n!(profile), i!(roots_pem));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { tls_new(handle, || tls::client_config(p, r)) }
}

/// New TLS 1.3 server configuration: `chain_pem` is the certificate chain (leaf first), `key_pem` the
/// leaf's PKCS#8 private key (ML-DSA, seed form). A key outside the profile or not matching the
/// certificate is `NEXTSSL_ERR_INVALID_INPUT`.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_tls_server_config_new(
    profile: *const c_char,
    chain_pem: *const NextsslIn,
    key_pem: *const NextsslIn,
    handle: *mut u64,
) -> i32 {
    let (p, c, k) = (n!(profile), i!(chain_pem), i!(key_pem));
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { tls_new(handle, || tls::server_config(p, c, k)) }
}

/// Free a TLS configuration. Connections already made from it keep working.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub extern "C" fn nextssl_tls_config_free(handle: u64) -> i32 {
    run_unit(|| handles::remove_tls_config(handle))
}

/// Start a client connection to `server_name` (DNS name or IP address, checked against the server's
/// certificate). Then pull the ClientHello and send it.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_tls_connect(
    config: u64,
    server_name: *const c_char,
    handle: *mut u64,
) -> i32 {
    let s = n!(server_name);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { tls_new(handle, || tls::connect(config, s)) }
}

/// Start a server connection for one accepted socket.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_tls_accept(config: u64, handle: *mut u64) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { tls_new(handle, || tls::accept(config)) }
}

/// Feed bytes received from the peer. `*consumed` is how many were taken; fewer than given only when
/// 16 KiB of plaintext is waiting (read it, then push the rest).
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_tls_push(
    handle: u64,
    data: *const NextsslIn,
    consumed: *mut usize,
) -> i32 {
    let d = i!(data);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { tls_count(consumed, || tls::push(handle, d)) }
}

/// Bytes to send to the peer, up to `out.cap` (`out.len` = count, 0 = nothing to send).
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_tls_pull(handle: u64, out: *mut NextsslOut) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    let buf = tr!(unsafe { out_bytes(out) });
    run_unit(|| {
        let n = tls::pull(handle, buf)?;
        // SAFETY: `out` was validated by `out_bytes` and `n <= cap`.
        unsafe { (*out).len = n };
        Ok(())
    })
}

/// Queue plaintext for the peer (sent once the handshake is done). `*written` is how much was taken:
/// at most 64 KiB waits unsent, pull and retry the rest.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_tls_write(
    handle: u64,
    data: *const NextsslIn,
    written: *mut usize,
) -> i32 {
    let d = i!(data);
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { tls_count(written, || tls::write(handle, d)) }
}

/// Plaintext from the peer, up to `out.cap` (`out.len` = count; 0 = none waiting). A peer that closed
/// the transport without close_notify is `NEXTSSL_ERR_PROTOCOL_ABORTED`, never a clean end.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_tls_read(handle: u64, out: *mut NextsslOut) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    let buf = tr!(unsafe { out_bytes(out) });
    run_unit(|| {
        let n = tls::read(handle, buf)?;
        // SAFETY: `out` was validated by `out_bytes` and `n <= cap`.
        unsafe { (*out).len = n };
        Ok(())
    })
}

/// Queue close_notify (then pull and send it).
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub extern "C" fn nextssl_tls_close(handle: u64) -> i32 {
    run_unit(|| tls::close(handle))
}

/// `*flags` = `NEXTSSL_TLS_*` bits: handshaking, wants write, readable, peer closed, wants read, failed.
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_tls_state(handle: u64, flags: *mut u32) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    if !unsafe { put(flags, 0) } {
        return NEXTSSL_ERR_NULL_POINTER;
    }
    run_unit(|| {
        let f = tls::state(handle)?;
        // SAFETY: `flags` was checked non-null and written above.
        unsafe { put(flags, f) };
        Ok(())
    })
}

/// JSON `{"profile","version","suite","group","handshaking","error"}` (null where not known yet).
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub unsafe extern "C" fn nextssl_tls_info_json(handle: u64, out: *mut NextsslOut) -> i32 {
    // SAFETY: forwarded under the pointer contract documented on this function and in the file header.
    unsafe { run(&[out], || Ok(vec![tls::info_json(handle)?.into()])) }
}

/// Free a TLS connection (its keys are wiped).
#[cfg(not(feature = "one-table"))]
#[no_mangle]
pub extern "C" fn nextssl_tls_free(handle: u64) -> i32 {
    run_unit(|| handles::remove_tls(handle).map(drop))
}

// Handle-range errors share the constant so a binding can tell a stale handle from bad input.
const _: () = assert!(NEXTSSL_ERR_BAD_HANDLE == 102);
