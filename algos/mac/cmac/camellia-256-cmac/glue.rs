//! Adapter: RustCrypto `cmac` over camellia::Camellia256 (camellia-256-cmac, NIST SP 800-38B) -> nextssl `Mac`. Key 32 bytes, tag 16 bytes.

use cmac::{Cmac, KeyInit, Mac as _};
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey, Zeroize};

const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        let mut mac = <Cmac<camellia::Camellia256> as KeyInit>::new_from_slice(key.as_bytes())
            .map_err(|_| Error::Backend("camellia-256-cmac key setup"))?;
        mac.update(data);
        let mut full = mac.finalize().into_bytes();
        out.copy_from_slice(full.as_slice());
        full.as_mut_slice().zeroize();
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Impl))
}
