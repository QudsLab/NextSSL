//! Adapter: RustCrypto `aes-kw` (camellia-256-kw) -> nextssl `BlockMode`.
//! Key 32 bytes, nonce/IV/tweak 0 bytes, cipher block 16 bytes.

use aes_kw::{AesKw, KeyInit};
use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_MIN: usize = 32;
const KEY_MAX: usize = 32;
const NONCE_MIN: usize = 0;
const NONCE_MAX: usize = 0;
const BLOCK_LEN: usize = 16;

/// Key lengths accepted (anything else is `InvalidLength`).
fn key_ok(len: usize) -> bool {
    len == 32
}

struct Mode {}

impl Mode {
    fn check(&self, key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
        if !key_ok(key.len()) {
            return Err(Error::InvalidLength {
                what: "key",
                got: key.len(),
                min: KEY_MIN,
                max: KEY_MAX,
            });
        }
        Len::range(NONCE_MIN, NONCE_MAX).check("nonce", nonce.len())
    }
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(32)),
            nonce: Some(Len::fixed(0)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.check(key, nonce)?;
        if pt.len() < 16 || pt.len() % 8 != 0 {
            return Err(Error::InvalidLength {
                what: "key data",
                got: pt.len(),
                min: 16,
                max: usize::MAX,
            });
        }
        let mut buf = vec![0u8; pt.len() + 16];
        let k = key.as_bytes();
        let n = AesKw::<camellia::Camellia256>::new_from_slice(k)
            .map_err(|_| Error::Backend("key setup"))?
            .wrap_key(pt, &mut buf)
            .map_err(|_| Error::InvalidInput("camellia-256-kw: cannot wrap this length"))?
            .len();
        buf.truncate(n);
        Ok(buf)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.check(key, nonce)?;
        if ct.len() < 16 || ct.len() % 8 != 0 {
            return Err(Error::InvalidLength {
                what: "wrapped key",
                got: ct.len(),
                min: 16,
                max: usize::MAX,
            });
        }
        let mut buf = Zeroizing::new(vec![0u8; ct.len()]);
        let k = key.as_bytes();
        let n = AesKw::<camellia::Camellia256>::new_from_slice(k)
            .map_err(|_| Error::Backend("key setup"))?
            .unwrap_key(ct, &mut buf)
            .map_err(|_| Error::AuthenticationFailed)?
            .len();
        buf.truncate(n);
        Ok(buf)
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode {}))
}
