//! Adapter: KDF-HMAC-SHA2 of Kerberos (RFC 8009 section 3) on `hmac` + `sha2` -> nextssl `Kdf`.
//! Glue only, no crypto logic: `out = first k bits of HMAC(ikm, 00000001 | salt (label) | 0x00 | info (context) | k)`,
//! with k = 8 * out.len() as a 32-bit big-endian number. Parameter `hash` = sha256 (default) or sha384.

use hmac::{Hmac, KeyInit, Mac as _};
use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey, Zeroize};

const IKM_MAX: usize = 1 << 16;
const PART_MAX: usize = 1 << 20;

#[derive(Clone, Copy)]
enum Hash {
    Sha256,
    Sha384,
}

struct Impl {
    hash: Hash,
}

impl Impl {
    fn out_max(&self) -> usize {
        match self.hash {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }
}

macro_rules! one_block {
    ($h:ty, $ikm:expr, $label:expr, $context:expr, $out:expr) => {{
        let mut mac = <Hmac<$h> as KeyInit>::new_from_slice($ikm)
            .map_err(|_| Error::Backend("kdf key setup"))?;
        mac.update(&[0, 0, 0, 1]);
        mac.update($label);
        mac.update(&[0]);
        mac.update($context);
        // at most 48 bytes (checked by the caller), so the bit count fits
        mac.update(&(($out.len() as u32) * 8).to_be_bytes());
        let mut full = mac.finalize().into_bytes();
        let n = $out.len();
        $out.copy_from_slice(&full.as_slice()[..n]);
        full.as_mut_slice().zeroize();
    }};
}

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, IKM_MAX)),
            salt: Some(Len::range(0, PART_MAX)),
            info: Some(Len::range(0, PART_MAX)),
            out: Some(Len::range(1, self.out_max())),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, IKM_MAX).check("ikm", ikm.len())?;
        Len::range(0, PART_MAX).check("salt", salt.len())?;
        Len::range(0, PART_MAX).check("info", info.len())?;
        Len::range(1, self.out_max()).check("out", out.len())?;
        match self.hash {
            Hash::Sha256 => one_block!(sha2::Sha256, ikm.as_bytes(), salt, info, out),
            Hash::Sha384 => one_block!(sha2::Sha384, ikm.as_bytes(), salt, info, out),
        }
        Ok(())
    }
}

/// Registry constructor. Param `hash` (enum, default `sha256`).
pub fn new(params: &Params) -> Result<Box<dyn Kdf>> {
    let hash = match params.opt_str("hash")?.unwrap_or("sha256") {
        "sha256" => Hash::Sha256,
        "sha384" => Hash::Sha384,
        _ => return Err(Error::ParamOutOfRange("hash")),
    };
    Ok(Box::new(Impl { hash }))
}
