//! Adapter: Qualcomm Turing stream cipher (reference TuringRef.c, verbatim C, symbols renamed
//! `nextssl__turing__*`) -> nextssl `StreamCipher`. Key 4..=32 bytes (multiple of 4), IV 0..=44 bytes
//! (multiple of 4, key + IV at most 48 bytes). The upstream keeps its state in globals, so calls are
//! serialised with a mutex. Raw keystream XOR, unauthenticated. UNTESTED (not yet compiled).

use std::sync::Mutex;

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};

const KEY_MIN: usize = 4;
const KEY_MAX: usize = 32;
const NONCE_MAX: usize = 44;
const KEY_IV_MAX: usize = 48;

/// The C state is global (K, R, keylen): one caller at a time.
static STATE: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__turing__shim_apply"]
        pub fn apply(
            key: *const u8,
            keylen: c_int,
            iv: *const u8,
            ivlen: c_int,
            data: *mut u8,
            len: u32,
        ) -> c_int;
    }
}

struct Cipher;

impl StreamCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY_MIN, KEY_MAX)),
            nonce: Some(Len::range(0, NONCE_MAX)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        Len::range(KEY_MIN, KEY_MAX).check("key", key.len())?;
        Len::range(0, NONCE_MAX).check("nonce", nonce.len())?;
        if key.len() % 4 != 0 {
            return Err(Error::InvalidInput(
                "key length must be a multiple of 4 bytes",
            ));
        }
        if nonce.len() % 4 != 0 {
            return Err(Error::InvalidInput(
                "nonce length must be a multiple of 4 bytes",
            ));
        }
        if key.len() + nonce.len() > KEY_IV_MAX {
            return Err(Error::InvalidInput(
                "key length + nonce length must be at most 48 bytes",
            ));
        }
        let len = u32::try_from(data.len()).map_err(|_| Error::InvalidInput("data too long"))?;
        let _guard = STATE
            .lock()
            .map_err(|_| Error::Backend("turing state lock poisoned"))?;
        // SAFETY: key and nonce are valid for exactly key.len() / nonce.len() bytes (checked above, both fit c_int) and are
        // only read; `data` is a valid mutable slice of `len` bytes, processed in place; the callee keeps no pointer, and
        // the global C state is only touched while `_guard` is held.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::apply(
                key.as_bytes().as_ptr(),
                key.len() as core::ffi::c_int,
                nonce.as_ptr(),
                nonce.len() as core::ffi::c_int,
                data.as_mut_ptr(),
                len,
            )
        };
        if rc != 0 {
            return Err(Error::Backend("stream setup failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Cipher))
}
