//! Adapter: DECT Standard Cipher (dectmon dsc.c, verbatim C, symbols renamed `nextssl__dect_dsc__*`) -> nextssl `StreamCipher`.
//! Glue only, no crypto logic. BROKEN: root API only. Key 8 bytes, nonce 5 bytes (the 40 IV bits the code reads,
//! little-endian), at most 2^24 bytes per call.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};

const MAX_LEN: usize = 16777216;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__dect_dsc__shim_apply"]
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
            key: Some(Len::fixed(8)),
            nonce: Some(Len::fixed(5)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        Len::fixed(8).check("key", key.len())?;
        Len::fixed(5).check("nonce", nonce.len())?;
        Len::range(0, MAX_LEN).check("data", data.len())?;
        // SAFETY: key and nonce are valid for the lengths passed (checked above) and only read; `data` is a valid
        // mutable slice processed in place; the callee keeps no pointer.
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
            return Err(Error::Backend("dect-dsc failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Cipher))
}
