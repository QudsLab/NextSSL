//! Adapter: RustCrypto `cfb-mode` (camellia-256-cfb) -> nextssl `BlockMode`.
//! Key 32 bytes, nonce/IV/tweak 16 bytes, cipher block 16 bytes.

use camellia::Camellia256;
use cfb_mode::cipher::KeyIvInit;
use cfb_mode::{BufDecryptor, BufEncryptor};
use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_MIN: usize = 32;
const KEY_MAX: usize = 32;
const NONCE_MIN: usize = 16;
const NONCE_MAX: usize = 16;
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
            nonce: Some(Len::fixed(16)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.check(key, nonce)?;
        let mut e = BufEncryptor::<Camellia256>::new_from_slices(key.as_bytes(), nonce)
            .map_err(|_| Error::Backend("camellia-256-cfb key/iv setup"))?;
        let mut buf = pt.to_vec();
        e.encrypt(&mut buf);
        Ok(buf)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.check(key, nonce)?;
        let mut d = BufDecryptor::<Camellia256>::new_from_slices(key.as_bytes(), nonce)
            .map_err(|_| Error::Backend("camellia-256-cfb key/iv setup"))?;
        let mut buf = Zeroizing::new(ct.to_vec());
        d.decrypt(&mut buf);
        Ok(buf)
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode {}))
}
