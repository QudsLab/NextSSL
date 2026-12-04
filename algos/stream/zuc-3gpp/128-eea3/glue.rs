//! Adapter: `zuc` crate `eea3` (3GPP 128-EEA3 on ZUC-128) -> nextssl `StreamCipher`.
//!
//! Key 16 bytes. Nonce 6 bytes: COUNT (u32, big-endian) || BEARER (0..=31) || DIRECTION (0 or 1).
//! BEARER and DIRECTION outside their range are rejected: the upstream would mask them silently.
//! Whole bytes only (bit length = 8 * data.len()). Unauthenticated: pair with a MAC.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};
use zuc::eea3::eea3_xor_inplace;

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 6;

struct Eea3;

impl StreamCipher for Eea3 {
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
        let count = u32::from_be_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        let bearer = nonce[4];
        let direction = nonce[5];
        if bearer > 31 {
            return Err(Error::InvalidInput("128-eea3: bearer must be 0..=31"));
        }
        if direction > 1 {
            return Err(Error::InvalidInput("128-eea3: direction must be 0 or 1"));
        }
        let mut ck = [0u8; KEY_LEN];
        ck.copy_from_slice(key.as_bytes());
        let bitlen = data
            .len()
            .checked_mul(8)
            .ok_or(Error::InvalidInput("128-eea3: data too long"))?;
        eea3_xor_inplace(count, bearer, direction, &ck, data, bitlen);
        zeroize::Zeroize::zeroize(&mut ck);
        Ok(())
    }
}

/// Registry constructor. This algorithm takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Eea3))
}
