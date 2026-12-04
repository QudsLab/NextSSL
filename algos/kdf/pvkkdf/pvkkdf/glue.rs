//! Adapter: Microsoft PVK key derivation (`sha1`) -> nextssl `Kdf`.
//! Glue only, no crypto logic: the derived key is `SHA-1(salt || ikm)` (the order of OpenSSL's PVKKDF, `ikm` = passphrase).
//! LEGACY: one unsalted-strength SHA-1 call, no work factor. Output exactly 20 bytes; no `info`.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};
use sha1::{Digest, Sha1};

const IKM_MAX: usize = 1 << 16;
const SALT_MAX: usize = 1 << 16;
const OUT: usize = 20;

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, IKM_MAX)),
            salt: Some(Len::range(0, SALT_MAX)),
            info: Some(Len::fixed(0)),
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, IKM_MAX).check("ikm", ikm.len())?;
        Len::range(0, SALT_MAX).check("salt", salt.len())?;
        if !info.is_empty() {
            return Err(Error::InvalidInput("this KDF has no info input"));
        }
        Len::fixed(OUT).check("out", out.len())?;
        let mut h = Sha1::new();
        h.update(salt);
        h.update(ikm.as_bytes());
        out.copy_from_slice(&h.finalize());
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Impl))
}
