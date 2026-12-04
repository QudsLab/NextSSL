//! Adapter: KDF_GOSTR3411_2012_256 (R 50.1.113-2016, RFC 7836 section 4.4) on `hmac` + `streebog` -> nextssl `Kdf`.
//! Glue only, no crypto logic: `out = HMAC_Streebog256(ikm, 0x01 | salt (label) | 0x00 | info (seed) | 0x01 | 0x00)`.
//! Output exactly 32 bytes.

use hmac::{KeyInit, Mac as _, SimpleHmac};
use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey, Zeroize};

const IKM_MAX: usize = 1 << 16;
const PART_MAX: usize = 1 << 20;
const OUT: usize = 32;

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, IKM_MAX)),
            salt: Some(Len::range(0, PART_MAX)),
            info: Some(Len::range(0, PART_MAX)),
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, IKM_MAX).check("ikm", ikm.len())?;
        Len::range(0, PART_MAX).check("salt", salt.len())?;
        Len::range(0, PART_MAX).check("info", info.len())?;
        Len::fixed(OUT).check("out", out.len())?;
        let mut mac =
            <SimpleHmac<streebog::Streebog256> as KeyInit>::new_from_slice(ikm.as_bytes())
                .map_err(|_| Error::Backend("kdf key setup"))?;
        mac.update(&[1]);
        mac.update(salt);
        mac.update(&[0]);
        mac.update(info);
        mac.update(&[1, 0]);
        let mut full = mac.finalize().into_bytes();
        out.copy_from_slice(full.as_slice());
        full.as_mut_slice().zeroize();
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Impl))
}
