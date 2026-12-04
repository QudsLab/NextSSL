//! Adapter: libsodium `crypto_secretstream_xchacha20poly1305` (verbatim C, symbols renamed `nextssl__secretstream_xchacha20poly1305__*`) -> nextssl
//! `Aead`, as a one-message stream: the nonce is the 24-byte stream header (never reuse it with the same key) and the
//! single message carries the FINAL tag; output = ciphertext + 17 bytes.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: usize = 32;
const NONCE: usize = 24;
const TAG: usize = 17;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__secretstream_xchacha20poly1305__shim_seal"]
        pub fn seal(
            key: *const u8,
            nonce: *const u8,
            aad: *const u8,
            aadlen: usize,
            pt: *const u8,
            ptlen: usize,
            ct: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__secretstream_xchacha20poly1305__shim_open"]
        pub fn open(
            key: *const u8,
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
            key: Some(Len::fixed(KEY)),
            nonce: Some(Len::fixed(NONCE)),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        Len::fixed(KEY).check("key", key.len())?;
        Len::fixed(NONCE).check("nonce", nonce.len())?;
        let mut ct = vec![0u8; pt.len() + TAG];
        // SAFETY: key and nonce have the checked lengths, aad and pt are read for their lengths, ct holds
        // pt.len() + TAG bytes (what the callee writes); no pointer is kept.
        let rc = unsafe {
            ffi::seal(
                key.as_bytes().as_ptr(),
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
        Len::fixed(KEY).check("key", key.len())?;
        Len::fixed(NONCE).check("nonce", nonce.len())?;
        Len::range(TAG, usize::MAX).check("ciphertext", ct.len())?;
        let mut pt = Zeroizing::new(vec![0u8; ct.len() - TAG]);
        // SAFETY: as in `seal`; pt holds ct.len() - TAG bytes.
        let rc = unsafe {
            ffi::open(
                key.as_bytes().as_ptr(),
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
