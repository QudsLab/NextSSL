//! Envelope and safe-API functions (`nextssl_hash`, `nextssl_encrypt_with_key`, ...). They go through the
//! `nextssl` and `nextssl-root` crates, which reach the whole catalog, so a one-algorithm build
//! (feature `one-table`) leaves them out.

use super::*;
use core::ffi::CStr;
use nextssl_core::Error;
use std::panic::{catch_unwind, AssertUnwindSafe};

type Op = fn(&str, &[u8]) -> nextssl_core::Result<Vec<u8>>;

#[allow(unsafe_code)]
mod abi {
    use super::*;

    /// # Safety
    /// Pointer contracts as documented on the exported functions.
    pub(super) unsafe fn run(
        alg: *const c_char,
        data: *const u8,
        data_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
        op: Op,
    ) -> i32 {
        if alg.is_null()
            || out_len.is_null()
            || (data.is_null() && data_len != 0)
            || (out.is_null() && out_cap != 0)
        {
            return NEXTSSL_ERR_NULL_POINTER;
        }
        if data_len > isize::MAX as usize {
            return NEXTSSL_ERR_INVALID_LENGTH;
        }
        let r = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `alg` is non-null and, per the documented contract, points to a
            // NUL-terminated string that stays valid for the duration of the call.
            let Ok(alg) = (unsafe { CStr::from_ptr(alg) }).to_str() else {
                return Err(Error::InvalidInput("algorithm name is not UTF-8"));
            };
            let input: &[u8] = if data_len == 0 {
                &[]
            } else {
                // SAFETY: `data` is non-null and `data_len <= isize::MAX` (both checked), and the
                // caller guarantees it points to `data_len` readable bytes not mutated during the call.
                unsafe { core::slice::from_raw_parts(data, data_len) }
            };
            op(alg, input)
        }));
        let res = match r {
            Ok(v) => v,
            Err(_) => return NEXTSSL_ERR_PANIC,
        };
        match res {
            Ok(buf) => {
                // SAFETY: `out_len` is non-null (checked) and the caller guarantees it is
                // valid for a `usize` write.
                unsafe { *out_len = buf.len() };
                if buf.len() > out_cap {
                    return NEXTSSL_ERR_BAD_OUTPUT_LEN;
                }
                if !buf.is_empty() {
                    // SAFETY: `out` is non-null when `out_cap > 0` (checked), the caller
                    // guarantees `out_cap` writable bytes, `buf.len() <= out_cap`, and `buf`
                    // is a distinct Rust allocation so the regions cannot overlap.
                    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), out, buf.len()) };
                }
                NEXTSSL_OK
            }
            Err(e) => e.code(),
        }
    }
    /// # Safety
    /// `p` must be null (only with `len == 0`) or point to `len` readable bytes.
    pub(super) unsafe fn slice<'a>(p: *const u8, len: usize) -> Option<&'a [u8]> {
        if len == 0 {
            Some(&[])
        } else if p.is_null() || len > isize::MAX as usize {
            None
        } else {
            // SAFETY: non-null, `len <= isize::MAX` (both checked), and the caller guarantees
            // `len` readable, unmutated bytes.
            Some(unsafe { core::slice::from_raw_parts(p, len) })
        }
    }

    /// # Safety
    /// `p` must be null or a valid NUL-terminated string.
    pub(super) unsafe fn cstr<'a>(p: *const c_char) -> Option<&'a CStr> {
        if p.is_null() {
            None
        } else {
            // SAFETY: non-null, NUL-terminated per the caller's contract.
            Some(unsafe { CStr::from_ptr(p) })
        }
    }

    /// Runs `f` (panics become `NEXTSSL_ERR_PANIC`) and copies its result to `out`, wiping the
    /// Rust-side copy. Sets `*out_len` to the required size; too small a buffer is
    /// `NEXTSSL_ERR_BAD_OUTPUT_LEN` and nothing is written.
    ///
    /// # Safety
    /// `out`/`out_cap`/`out_len` follow the contract of the exported functions.
    pub(super) unsafe fn finish(
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
        f: impl FnOnce() -> nextssl_core::Result<nextssl_core::Zeroizing<Vec<u8>>>,
    ) -> i32 {
        if out_len.is_null() || (out.is_null() && out_cap != 0) {
            return NEXTSSL_ERR_NULL_POINTER;
        }
        let res = match catch_unwind(AssertUnwindSafe(f)) {
            Ok(v) => v,
            Err(_) => return NEXTSSL_ERR_PANIC,
        };
        match res {
            Ok(buf) => {
                // SAFETY: `out_len` is non-null (checked) and valid for a `usize` write.
                unsafe { *out_len = buf.len() };
                if buf.len() > out_cap {
                    return NEXTSSL_ERR_BAD_OUTPUT_LEN;
                }
                if !buf.is_empty() {
                    // SAFETY: `out` is non-null when `out_cap > 0`, has `out_cap >= buf.len()`
                    // writable bytes, and `buf` is a distinct Rust allocation.
                    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), out, buf.len()) };
                }
                NEXTSSL_OK
            }
            Err(e) => e.code(),
        }
    }
}

/// Hash `data` with a safe/standard tier algorithm.
///
/// # Safety
/// `alg` must be a valid NUL-terminated string. `data` must point to `data_len` readable
/// bytes (may be null only when `data_len` is 0). `out` must point to `out_cap` writable
/// bytes (may be null only when `out_cap` is 0). `out_len` must be valid for one `size_t` write.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn nextssl_hash(
    alg: *const c_char,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: forwarded under the same contract documented above.
    unsafe { abi::run(alg, data, data_len, out, out_cap, out_len, nextssl::hash) }
}

/// Hash `data` with any-tier algorithm.
///
/// # Safety
/// `alg` must be a valid NUL-terminated string. `data` must point to `data_len` readable
/// bytes (may be null only when `data_len` is 0). `out` must point to `out_cap` writable
/// bytes (may be null only when `out_cap` is 0). `out_len` must be valid for one `size_t` write.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn nextssl_root_hash(
    alg: *const c_char,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: forwarded under the same contract documented above.
    unsafe {
        abi::run(
            alg,
            data,
            data_len,
            out,
            out_cap,
            out_len,
            nextssl_root::hash,
        )
    }
}

/// Encode `data` (safe/standard tier).
///
/// # Safety
/// `alg` must be a valid NUL-terminated string. `data` must point to `data_len` readable
/// bytes (may be null only when `data_len` is 0). `out` must point to `out_cap` writable
/// bytes (may be null only when `out_cap` is 0). `out_len` must be valid for one `size_t` write.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn nextssl_encode(
    alg: *const c_char,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: forwarded under the same contract documented above.
    unsafe { abi::run(alg, data, data_len, out, out_cap, out_len, nextssl::encode) }
}

/// Encode `data` (any tier).
///
/// # Safety
/// `alg` must be a valid NUL-terminated string. `data` must point to `data_len` readable
/// bytes (may be null only when `data_len` is 0). `out` must point to `out_cap` writable
/// bytes (may be null only when `out_cap` is 0). `out_len` must be valid for one `size_t` write.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn nextssl_root_encode(
    alg: *const c_char,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: forwarded under the same contract documented above.
    unsafe {
        abi::run(
            alg,
            data,
            data_len,
            out,
            out_cap,
            out_len,
            nextssl_root::encode,
        )
    }
}

/// Strictly decode `data` (safe/standard tier).
///
/// # Safety
/// `alg` must be a valid NUL-terminated string. `data` must point to `data_len` readable
/// bytes (may be null only when `data_len` is 0). `out` must point to `out_cap` writable
/// bytes (may be null only when `out_cap` is 0). `out_len` must be valid for one `size_t` write.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn nextssl_decode(
    alg: *const c_char,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: forwarded under the same contract documented above.
    unsafe { abi::run(alg, data, data_len, out, out_cap, out_len, nextssl::decode) }
}

/// Strictly decode `data` (any tier).
///
/// # Safety
/// `alg` must be a valid NUL-terminated string. `data` must point to `data_len` readable
/// bytes (may be null only when `data_len` is 0). `out` must point to `out_cap` writable
/// bytes (may be null only when `out_cap` is 0). `out_len` must be valid for one `size_t` write.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn nextssl_root_decode(
    alg: *const c_char,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: forwarded under the same contract documented above.
    unsafe {
        abi::run(
            alg,
            data,
            data_len,
            out,
            out_cap,
            out_len,
            nextssl_root::decode,
        )
    }
}

fn alg_str(a: &CStr) -> nextssl_core::Result<&str> {
    a.to_str()
        .map_err(|_| Error::InvalidInput("algorithm name is not UTF-8"))
}

/// Reads the (alg, key, aad, data) inputs shared by the envelope functions.
macro_rules! envelope_inputs {
    ($alg:expr, $key:expr, $key_len:expr, $aad:expr, $aad_len:expr, $data:expr, $data_len:expr) => {{
        if [$key_len, $aad_len, $data_len]
            .iter()
            .any(|&l| l > isize::MAX as usize)
        {
            return NEXTSSL_ERR_INVALID_LENGTH;
        }
        // SAFETY: forwarded under the contract documented on the exported functions.
        let parts = unsafe {
            (
                abi::cstr($alg),
                abi::slice($key, $key_len),
                abi::slice($aad, $aad_len),
                abi::slice($data, $data_len),
            )
        };
        match parts {
            (Some(a), Some(k), Some(x), Some(d)) => (a, k, x, d),
            _ => return NEXTSSL_ERR_NULL_POINTER,
        }
    }};
}

/// Encrypts `pt` into a COSE_Encrypt0 envelope (binary CBOR). `alg` is `"xchacha20-poly1305"`
/// or `"aes-256-gcm"`; `key` must be 32 bytes. `aad` is authenticated but not stored.
///
/// # Safety
/// `alg` must be a NUL-terminated string. Each pointer must reference its stated length of
/// readable bytes (null only when the length is 0). `out` must reference `out_cap` writable
/// bytes (null only when 0). `out_len` must be valid for one `size_t` write.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn nextssl_encrypt_with_key(
    alg: *const c_char,
    key: *const u8,
    key_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let (alg, key, aad, pt) = envelope_inputs!(alg, key, key_len, aad, aad_len, pt, pt_len);
    // SAFETY: forwarded under the same contract documented above.
    unsafe {
        abi::finish(out, out_cap, out_len, || {
            let alg = nextssl::AeadAlg::from_id(alg_str(alg)?)?;
            let key = nextssl::SymmetricKey::from_bytes(key, nextssl_core::Len::range(0, 4096))?;
            nextssl::encrypt_with_key(&key, pt, aad, alg).map(nextssl_core::Zeroizing::new)
        })
    }
}

/// Decrypts a COSE_Encrypt0 envelope made by `nextssl_encrypt_with_key`. The algorithm is read
/// from the authenticated header. Failure releases no plaintext.
///
/// # Safety
/// Each pointer must reference its stated length of readable bytes (null only when the length
/// is 0). `out` must reference `out_cap` writable bytes (null only when 0). `out_len` must be
/// valid for one `size_t` write.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn nextssl_decrypt(
    key: *const u8,
    key_len: usize,
    aad: *const u8,
    aad_len: usize,
    envelope: *const u8,
    envelope_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if [key_len, aad_len, envelope_len]
        .iter()
        .any(|&l| l > isize::MAX as usize)
    {
        return NEXTSSL_ERR_INVALID_LENGTH;
    }
    // SAFETY: forwarded under the contract documented above.
    let parts = unsafe {
        (
            abi::slice(key, key_len),
            abi::slice(aad, aad_len),
            abi::slice(envelope, envelope_len),
        )
    };
    let (Some(key), Some(aad), Some(env)) = parts else {
        return NEXTSSL_ERR_NULL_POINTER;
    };
    // SAFETY: forwarded under the same contract documented above.
    unsafe {
        abi::finish(out, out_cap, out_len, || {
            let key = nextssl::SymmetricKey::from_bytes(key, nextssl_core::Len::range(0, 4096))?;
            nextssl::decrypt(&key, env, aad)
        })
    }
}

/// Signs `msg` into a COSE_Sign1 envelope. `alg` is `"ml-dsa-65"` or `"ed25519"`; `sk` is the
/// algorithm's 32-byte private key.
///
/// # Safety
/// `alg` must be a NUL-terminated string. Each pointer must reference its stated length of
/// readable bytes (null only when the length is 0). `out` must reference `out_cap` writable
/// bytes (null only when 0). `out_len` must be valid for one `size_t` write.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn nextssl_sign(
    alg: *const c_char,
    sk: *const u8,
    sk_len: usize,
    aad: *const u8,
    aad_len: usize,
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let (alg, sk, aad, msg) = envelope_inputs!(alg, sk, sk_len, aad, aad_len, msg, msg_len);
    // SAFETY: forwarded under the same contract documented above.
    unsafe {
        abi::finish(out, out_cap, out_len, || {
            let alg = nextssl::SignAlg::from_id(alg_str(alg)?)?;
            let sk = nextssl::PrivateKey::from_bytes(sk, nextssl_core::Len::range(0, 1 << 16))?;
            nextssl::sign(alg, &sk, msg, aad).map(nextssl_core::Zeroizing::new)
        })
    }
}

/// Verifies a COSE_Sign1 envelope and writes its payload to `out`. The envelope must name
/// exactly `alg`. A bad signature is `NEXTSSL_ERR_AUTHENTICATION_FAILED`.
///
/// # Safety
/// `alg` must be a NUL-terminated string. Each pointer must reference its stated length of
/// readable bytes (null only when the length is 0). `out` must reference `out_cap` writable
/// bytes (null only when 0). `out_len` must be valid for one `size_t` write.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn nextssl_verify(
    alg: *const c_char,
    pk: *const u8,
    pk_len: usize,
    aad: *const u8,
    aad_len: usize,
    envelope: *const u8,
    envelope_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let (alg, pk, aad, env) =
        envelope_inputs!(alg, pk, pk_len, aad, aad_len, envelope, envelope_len);
    // SAFETY: forwarded under the same contract documented above.
    unsafe {
        abi::finish(out, out_cap, out_len, || {
            let alg = nextssl::SignAlg::from_id(alg_str(alg)?)?;
            let pk = nextssl::PublicKey::from_bytes(pk, nextssl_core::Len::range(0, 1 << 20))?;
            nextssl::verify(alg, &pk, env, aad).map(nextssl_core::Zeroizing::new)
        })
    }
}
