//! Adapter: VMPC-R (designer's C, verbatim, symbols renamed `nextssl__vmpc_r__*`) -> nextssl `StreamCipher`. Glue only, no crypto logic.
//! Key and nonce 1..=256 bytes, at most 2^28 bytes per call. The upstream keeps its state in globals: calls are
//! serialised by a mutex. Unauthenticated: pair with a MAC.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};
use std::sync::Mutex;

const KEY_MAX: usize = 256;
const NONCE_MAX: usize = 256;
const MAX_LEN: usize = 1 << 28;

/// The reference code has file-scope state (LFSR, FSM): one call at a time.
static LOCK: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__vmpc_r__shim_apply"]
        pub fn apply(
            key: *const u8,
            keylen: usize,
            iv: *const u8,
            ivlen: usize,
            data: *mut u8,
            len: usize,
        ) -> c_int;
    }
}

struct Cipher;

impl StreamCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, KEY_MAX)),
            nonce: Some(Len::range(1, NONCE_MAX)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        Len::range(1, KEY_MAX).check("key", key.len())?;
        Len::range(1, NONCE_MAX).check("nonce", nonce.len())?;
        Len::range(0, MAX_LEN).check("data", data.len())?;
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: key and nonce are valid for the lengths passed (checked above) and only read; `data` is a valid
        // mutable slice processed in place; the callee keeps no pointer; the mutex serialises the upstream's global state.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::apply(
                key.as_bytes().as_ptr(),
                key.len(),
                nonce.as_ptr(),
                nonce.len(),
                data.as_mut_ptr(),
                data.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("vmpc-r failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Cipher))
}
