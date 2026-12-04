//! Adapter: RustCrypto `hmac::SimpleHmac` + `streebog` =0.11.0 (streebog::Streebog512) -> nextssl `Mac`.
//! Key: 1..=2^28 bytes. Tag: 16..=64 bytes (leftmost bytes of the full HMAC). Glue only.

use hmac::{KeyInit, Mac as _, SimpleHmac};
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey, Zeroize};

const KEY_MIN: usize = 1;
const KEY_MAX: usize = 1 << 28;
const TAG_MIN: usize = 16;
const TAG_MAX: usize = 64;

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY_MIN, KEY_MAX)),
            tag: Some(Len::range(TAG_MIN, TAG_MAX)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(KEY_MIN, KEY_MAX).check("key", key.len())?;
        Len::range(TAG_MIN, TAG_MAX).check("tag", out.len())?;
        let mut mac =
            <SimpleHmac<streebog::Streebog512> as KeyInit>::new_from_slice(key.as_bytes())
                .map_err(|_| Error::Backend("hmac-gostr3411-2012-512 key setup"))?;
        mac.update(data);
        let mut full = mac.finalize().into_bytes();
        out.copy_from_slice(&full.as_slice()[..out.len()]);
        full.as_mut_slice().zeroize();
        Ok(())
    }
}

/// Registry constructor (no parameters).
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Impl))
}
