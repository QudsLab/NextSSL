//! Adapter: `enocoro128v2` crate (Enocoro-128v2, ISO/IEC 29192-3) -> nextssl `StreamCipher`.
//!
//! Key 16 bytes, IV (nonce) 8 bytes. Raw keystream XOR only, unauthenticated: pair with a MAC.

use enocoro128v2::Enocoro128;
use nextssl_core::{Len, Params, Result, Sizes, StreamCipher, SymmetricKey};
use zeroize::Zeroize;

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 8;

struct Enocoro;

impl StreamCipher for Enocoro {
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
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(key.as_bytes());
        let mut iv = [0u8; NONCE_LEN];
        iv.copy_from_slice(nonce);
        Enocoro128::apply_keystream_static(&k, &iv, data);
        k.zeroize();
        Ok(())
    }
}

/// Registry constructor. This algorithm takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Enocoro))
}
