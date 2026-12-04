//! Adapter: OCB2-AES128 (Mumble CryptStateOCB2, verbatim C++, symbols renamed `nextssl__ocb2_aes128__*`) -> nextssl `Aead`.
//! Glue only, no crypto logic. BROKEN: root API only. Key 16 bytes, nonce 16 bytes, tag 16 bytes. No associated data:
//! a non-empty `aad` is an error. Inputs that the upstream treats as a possible XEX* attack are refused.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_MIN: usize = 16;
const KEY_MAX: usize = 16;
const NONCE: usize = 16;
const TAG: usize = 16;

extern crate nextssl_ossl_min as _;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__ocb2_aes128__shim_seal"]
        pub fn seal(
            key: *const u8,
            keylen: usize,
            nonce: *const u8,
            aad: *const u8,
            aadlen: usize,
            pt: *const u8,
            ptlen: usize,
            ct: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__ocb2_aes128__shim_open"]
        pub fn open(
            key: *const u8,
            keylen: usize,
            nonce: *const u8,
            aad: *const u8,
            aadlen: usize,
            ct: *const u8,
            ctlen: usize,
            pt: *mut u8,
        ) -> c_int;
    }
}

struct Impl;

impl Aead for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY_MIN, KEY_MAX)),
            nonce: Some(Len::fixed(NONCE)),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        Len::range(KEY_MIN, KEY_MAX).check("key", key.len())?;
        Len::fixed(NONCE).check("nonce", nonce.len())?;
        let mut ct = vec![0u8; pt.len() + TAG];
        if !aad.is_empty() {
            return Err(Error::InvalidInput("this algorithm has no associated data"));
        }
        // SAFETY: key and nonce have the checked lengths, aad and pt are read for their lengths, ct holds
        // pt.len() + TAG bytes (what the callee writes); no pointer is kept.
        let rc = unsafe {
            ffi::seal(
                key.as_bytes().as_ptr(),
                key.len(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                pt.as_ptr(),
                pt.len(),
                ct.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput("seal refused the key or the input"));
        }
        Ok(ct)
    }

    #[allow(unsafe_code)]
    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        Len::range(KEY_MIN, KEY_MAX).check("key", key.len())?;
        Len::fixed(NONCE).check("nonce", nonce.len())?;
        Len::range(TAG, usize::MAX).check("ciphertext", ct.len())?;
        let mut pt = Zeroizing::new(vec![0u8; ct.len() - TAG]);
        if !aad.is_empty() {
            return Err(Error::InvalidInput("this algorithm has no associated data"));
        }
        // SAFETY: as in `seal`; pt holds ct.len() - TAG bytes.
        let rc = unsafe {
            ffi::open(
                key.as_bytes().as_ptr(),
                key.len(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                ct.as_ptr(),
                ct.len(),
                pt.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::AuthenticationFailed);
        }
        Ok(pt)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(Impl))
}
