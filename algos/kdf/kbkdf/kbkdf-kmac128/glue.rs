//! Adapter: SP 800-108r1 section 4.4, KDF using KMAC128 (`tiny-keccak`) -> nextssl `Kdf`.
//! Glue only, no crypto logic: the derived key is `KMAC128(K = ikm, X = info (context), L = output length, S = salt (label))`.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};
use tiny_keccak::{Hasher, Kmac};

const IKM_MAX: usize = 1 << 20;
const SALT_MAX: usize = 1 << 16;
const INFO_MAX: usize = 1 << 20;
const OUT_MAX: usize = 1 << 20;

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, IKM_MAX)),
            salt: Some(Len::range(0, SALT_MAX)),
            info: Some(Len::range(0, INFO_MAX)),
            out: Some(Len::range(1, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, IKM_MAX).check("ikm", ikm.len())?;
        Len::range(0, SALT_MAX).check("salt", salt.len())?;
        Len::range(0, INFO_MAX).check("info", info.len())?;
        if out.is_empty() {
            return Err(Error::InvalidLength {
                what: "out",
                got: 0,
                min: 1,
                max: OUT_MAX,
            });
        }
        Len::range(1, OUT_MAX).check("out", out.len())?;
        let mut mac = Kmac::v128(ikm.as_bytes(), salt);
        mac.update(info);
        mac.finalize(out);
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Impl))
}
