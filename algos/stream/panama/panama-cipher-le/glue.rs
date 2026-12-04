//! Adapter: Crypto++ PanamaCipher<LittleEndian> (verbatim Crypto++, namespace renamed) -> nextssl `StreamCipher`. PANAMA stream cipher, little-endian, 256-bit key and IV.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Raw keystream XOR, unauthenticated: pair with a MAC.

use core::ffi::c_int;
use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 32;
/// 2^32 bytes, or every length `usize` can hold on 32-bit targets.
const DATA_MAX: usize = if usize::BITS > 32 {
    (1u64 << 32) as usize
} else {
    usize::MAX
};

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__panama_cipher_le__xor"]
        fn xor(
            key: *const u8,
            keylen: usize,
            iv: *const u8,
            ivlen: usize,
            data: *mut u8,
            len: usize,
        ) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn run(key: &[u8], iv: &[u8], data: &mut [u8]) -> bool {
        // SAFETY: every pointer comes from a valid slice used only for its length; no pointer is kept; exceptions are caught.
        unsafe {
            xor(
                key.as_ptr(),
                key.len(),
                iv.as_ptr(),
                iv.len(),
                data.as_mut_ptr(),
                data.len(),
            ) == 0
        }
    }
}

struct Impl;

impl StreamCipher for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        Len::range(0, DATA_MAX).check("data", data.len())?;
        if ffi::run(key.as_bytes(), nonce, data) {
            Ok(())
        } else {
            Err(Error::Backend("crypto++ stream cipher"))
        }
    }
}

/// Registry constructor (no parameters).
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Impl))
}
