//! Adapter: `kcipher2` crate (KCipher-2, RFC 7008) -> nextssl `StreamCipher`.
//!
//! Key 16 bytes, IV (nonce) 16 bytes. Raw keystream XOR only, unauthenticated: pair with a MAC.
//! The upstream keystream limit (none) is still reported as an error and no byte is written then.

use kcipher2::cipher::{KeyIvInit, StreamCipher as _};
use kcipher2::KCipher2;
use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 16;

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
        let mut c = KCipher2::new_from_slices(key.as_bytes(), nonce)
            .map_err(|_| Error::Backend("kcipher-2 key/iv setup"))?;
        c.try_apply_keystream(data)
            .map_err(|_| Error::InvalidInput("kcipher-2: keystream limit exceeded"))
    }
}

/// Registry constructor. This algorithm takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Impl))
}
