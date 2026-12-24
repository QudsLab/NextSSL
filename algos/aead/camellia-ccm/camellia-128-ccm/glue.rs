//! Adapter: RustCrypto generic `ccm` Ccm<camellia::Camellia128, U16, U12> (camellia-128-ccm) -> nextssl `Aead`.
//! Key 16 bytes, nonce 12 bytes, tag 16 bytes. Output of `seal` is `ciphertext || tag`.

use ccm::aead::consts::{U12, U16};
use ccm::aead::{AeadInOut, KeyInit, Nonce};
use ccm::Ccm;

type G = Ccm<camellia::Camellia128, U16, U12>;
use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

fn seal_g<C: AeadInOut + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>> {
    let cipher = C::new_from_slice(key).map_err(|_| Error::Backend("key setup"))?;
    let nonce = Nonce::<C>::try_from(nonce).map_err(|_| Error::Backend("nonce"))?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(pt.len() + TAG_LEN)
        .map_err(|_| Error::Backend("allocation failed"))?;
    buf.extend_from_slice(pt);
    cipher
        .encrypt_in_place(&nonce, aad, &mut buf)
        .map_err(|_| Error::InvalidInput("input too long"))?;
    Ok(buf)
}

fn open_g<C: AeadInOut + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = C::new_from_slice(key).map_err(|_| Error::Backend("key setup"))?;
    let nonce = Nonce::<C>::try_from(nonce).map_err(|_| Error::Backend("nonce"))?;
    let mut buf = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(ct.len())
        .map_err(|_| Error::Backend("allocation failed"))?;
    buf.extend_from_slice(ct);
    // `buf` is wiped on drop: no unauthenticated plaintext is released.
    cipher
        .decrypt_in_place(&nonce, aad, &mut *buf)
        .map_err(|_| Error::AuthenticationFailed)?;
    Ok(buf)
}

struct Cipher;

impl Cipher {
    fn check(key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())
    }
}

impl Aead for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        Self::check(key, nonce)?;
        seal_g::<G>(key.as_bytes(), nonce, aad, pt)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        Self::check(key, nonce)?;
        Len::range(TAG_LEN, usize::MAX).check("ciphertext", ct.len())?;
        open_g::<G>(key.as_bytes(), nonce, aad, ct)
    }
}

/// Registry constructor. camellia-128-ccm takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(Cipher))
}
