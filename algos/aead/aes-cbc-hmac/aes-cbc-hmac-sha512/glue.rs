//! Adapter: A256CBC-HS512 authenticated encryption (RFC 7518 section 5.2, `askar-crypto`) -> nextssl `Aead`.
//! Glue only, no crypto logic. Key 64 bytes (MAC half, then AES half), nonce (IV) 16 bytes, tag 32 bytes. The
//! output is the PKCS#7-padded CBC ciphertext followed by the tag. Every failure to open is the one `AuthenticationFailed`.

use askar_crypto::{
    alg::aes::{A256CbcHs512, AesKey},
    encrypt::KeyAeadInPlace,
    repr::KeySecretBytes,
};
use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: usize = 64;
const NONCE: usize = 16;
const TAG: usize = 32;

struct Impl;

fn load(key: &SymmetricKey) -> Result<AesKey<A256CbcHs512>> {
    Len::fixed(KEY).check("key", key.len())?;
    AesKey::<A256CbcHs512>::from_secret_bytes(key.as_bytes())
        .map_err(|_| Error::Backend("key setup"))
}

impl Aead for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY)),
            nonce: Some(Len::fixed(NONCE)),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let k = load(key)?;
        Len::fixed(NONCE).check("nonce", nonce.len())?;
        // room for the padding and the tag, so that the plaintext is never copied by a reallocation
        let mut buf = Vec::with_capacity(pt.len() + NONCE + TAG);
        buf.extend_from_slice(pt);
        k.encrypt_in_place(&mut buf, nonce, aad)
            .map_err(|_| Error::Backend("encryption failed"))?;
        Ok(buf)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let k = load(key)?;
        Len::fixed(NONCE).check("nonce", nonce.len())?;
        Len::range(TAG, usize::MAX).check("ciphertext", ct.len())?;
        let mut buf = Zeroizing::new(ct.to_vec());
        k.decrypt_in_place(&mut *buf, nonce, aad)
            .map_err(|_| Error::AuthenticationFailed)?;
        Ok(buf)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(Impl))
}
