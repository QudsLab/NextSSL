//! Adapter: PC1-128 stream cipher with feedback (Alexander Pukall, pc1cod128.c, verbatim C, symbols renamed `nextssl__pc1_128__*`)
//! -> nextssl `BlockMode` (encrypt and decrypt differ, so it is not a plain keystream XOR). Key exactly 16 bytes, no nonce
//! (a non-empty nonce is an error), block 1 (a byte stream). The upstream keeps its state in globals, so calls are serialised
//! with a mutex. Unauthenticated. UNTESTED (not yet compiled).

use std::sync::Mutex;

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_LEN: usize = 16;

/// The C state is global: one caller at a time.
static STATE: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__pc1_128__shim_crypt"]
        pub fn crypt(
            decrypt: c_int,
            key: *const u8,
            keylen: usize,
            src: *const u8,
            dst: *mut u8,
            len: usize,
        ) -> c_int;
    }
}

struct Impl;

impl Impl {
    fn run(
        &self,
        decrypt: bool,
        key: &SymmetricKey,
        nonce: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(0).check("nonce", nonce.len())?;
        if out.len() != input.len() {
            return Err(Error::Backend("output buffer length mismatch"));
        }
        if input.is_empty() {
            return Ok(());
        }
        let _guard = STATE
            .lock()
            .map_err(|_| Error::Backend("pc1 state lock poisoned"))?;
        // SAFETY: key is valid for KEY_LEN bytes (checked above) and only read; `input` and `out` are live slices of
        // `input.len()` bytes (equal lengths, checked above), `input` read only, `out` written byte by byte; the callee keeps
        // no pointer, and the global C state is only touched while `_guard` is held.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::crypt(
                decrypt as core::ffi::c_int,
                key.as_bytes().as_ptr(),
                KEY_LEN,
                input.as_ptr(),
                out.as_mut_ptr(),
                input.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("pc1 failed"));
        }
        Ok(())
    }
}

impl BlockMode for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(0)),
            block: Some(Len::fixed(1)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; pt.len()];
        self.run(false, key, nonce, pt, &mut out)?;
        Ok(out)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(vec![0u8; ct.len()]);
        self.run(true, key, nonce, ct, &mut out)?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Impl))
}
