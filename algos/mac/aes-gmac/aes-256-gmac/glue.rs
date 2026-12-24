//! Adapter: RustCrypto `aes-gcm` (GMAC, NIST SP 800-38D section 7.1) -> nextssl `Mac`.
//!
//! GMAC is GCM with an empty plaintext. A MAC call has only `key` and `data`, so the 96-bit IV
//! travels in `data`: **`data` = 12-byte IV || associated data** (the associated data may be
//! empty). The tag is 16 bytes. The caller owns IV uniqueness: authenticating two different
//! messages under one key and one IV lets an attacker forge tags (recover the GHASH key), so
//! never reuse an IV. `sizes().block = 12` records the IV prefix length.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce};
use aes_gcm::AesGcm;
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey, Zeroizing};

const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;

fn gmac_g<C: AeadInOut + KeyInit>(key: &[u8], iv: &[u8], aad: &[u8]) -> Result<[u8; TAG_LEN]> {
    let cipher = C::new_from_slice(key).map_err(|_| Error::Backend("aes-256-gmac key setup"))?;
    let nonce = Nonce::<C>::try_from(iv).map_err(|_| Error::Backend("aes-256-gmac iv"))?;
    // Empty plaintext: the in-place buffer ends up holding only the tag.
    let mut buf = Vec::new();
    cipher
        .encrypt_in_place(&nonce, aad, &mut buf)
        .map_err(|_| Error::InvalidInput("aes-256-gmac: input too long"))?;
    <[u8; TAG_LEN]>::try_from(&buf[..]).map_err(|_| Error::Backend("aes-256-gmac tag"))
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(32)),
            tag: Some(Len::fixed(TAG_LEN)),
            block: Some(Len::fixed(IV_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        Len::range(IV_LEN, usize::MAX).check("data (12-byte IV || aad)", data.len())?;
        let (iv, aad) = data.split_at(IV_LEN);
        let k = key.as_bytes();
        Len::fixed(32).check("key", k.len())?;
        let t = Zeroizing::new(gmac_g::<AesGcm<aes::Aes256, U12>>(k, iv, aad)?);
        out.copy_from_slice(&t[..]);
        Ok(())
    }
}

/// Registry constructor. AES-GMAC takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Impl))
}
