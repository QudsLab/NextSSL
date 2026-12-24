//! Adapter: RustCrypto `hmac` + `sha2` (HMAC-SHA512-224, RFC 2104 / FIPS 198-1) -> nextssl `Mac`.
//!
//! Key: 1..=2^28 bytes (empty key refused). Tag: 16..=28 bytes; the tag is the leftmost
//! `out.len()` bytes of the full 28-byte HMAC, so truncation happens only when the caller asks
//! for a declared shorter length. Verification is constant time (trait default over `ct_eq`).

use hmac::{Hmac, KeyInit, Mac as _};
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, Stream, SymmetricKey, Zeroize};
use sha2::Sha512_224;

const KEY_MIN: usize = 1;
const KEY_MAX: usize = 1 << 28;
const TAG_MIN: usize = 16;
const TAG_MAX: usize = 28;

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
        let mut mac = <Hmac<Sha512_224> as KeyInit>::new_from_slice(key.as_bytes())
            .map_err(|_| Error::Backend("hmac-sha512-224 key setup"))?;
        mac.update(data);
        let mut full = mac.finalize().into_bytes();
        out.copy_from_slice(&full.as_slice()[..out.len()]);
        full.as_mut_slice().zeroize();
        Ok(())
    }

    fn start(&self, key: &SymmetricKey) -> Result<Box<dyn Stream>> {
        Len::range(KEY_MIN, KEY_MAX).check("key", key.len())?;
        let mac = <Hmac<Sha512_224> as KeyInit>::new_from_slice(key.as_bytes())
            .map_err(|_| Error::Backend("hmac-sha512-224 key setup"))?;
        Ok(Box::new(St(mac)))
    }
}

/// Incremental state: the upstream's own `update` / `finalize`.
struct St(Hmac<Sha512_224>);

impl Stream for St {
    fn update(&mut self, data: &[u8]) -> Result<()> {
        self.0.update(data);
        Ok(())
    }

    fn finish(self: Box<Self>, out: &mut [u8]) -> Result<()> {
        Len::range(TAG_MIN, TAG_MAX).check("tag", out.len())?;
        let mut full = self.0.finalize().into_bytes();
        out.copy_from_slice(&full.as_slice()[..out.len()]);
        full.as_mut_slice().zeroize();
        Ok(())
    }
}

/// Registry constructor. HMAC-SHA512-224 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Impl))
}
