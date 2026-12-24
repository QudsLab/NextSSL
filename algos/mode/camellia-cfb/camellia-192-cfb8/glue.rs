//! Adapter: RustCrypto `cfb8` (camellia-192-cfb8) -> nextssl `BlockMode`.
//! Key 24 bytes, nonce/IV/tweak 16 bytes, cipher block 16 bytes.

use camellia::Camellia192;
use cfb8::cipher::block_padding::NoPadding;
use cfb8::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_MIN: usize = 24;
const KEY_MAX: usize = 24;
const NONCE_MIN: usize = 16;
const NONCE_MAX: usize = 16;
const BLOCK_LEN: usize = 16;

/// Key lengths accepted (anything else is `InvalidLength`).
fn key_ok(len: usize) -> bool {
    len == 24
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
            key: Some(Len::fixed(24)),
            nonce: Some(Len::fixed(16)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.check(key, nonce)?;
        let e = cfb8::Encryptor::<Camellia192>::new_from_slices(key.as_bytes(), nonce)
            .map_err(|_| Error::Backend("camellia-192-cfb8 key/iv setup"))?;
        Ok(e.encrypt_padded_vec::<NoPadding>(pt))
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.check(key, nonce)?;
        let d = cfb8::Decryptor::<Camellia192>::new_from_slices(key.as_bytes(), nonce)
            .map_err(|_| Error::Backend("camellia-192-cfb8 key/iv setup"))?;
        let mut buf = Zeroizing::new(ct.to_vec());
        let n = d
            .decrypt_padded::<NoPadding>(&mut buf)
            .map_err(|_| Error::InvalidInput("camellia-192-cfb8: bad length"))?
            .len();
        buf.truncate(n);
        Ok(buf)
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode {}))
}
