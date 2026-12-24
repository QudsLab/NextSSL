//! Adapter: RustCrypto `ofb` (camellia-256-ofb) -> nextssl `StreamCipher`.
//! Key 32 bytes, nonce/IV 16 bytes. Unauthenticated: pair with a MAC or use an AEAD.
//! Applying the keystream twice restores the data.

use camellia::Camellia256;
use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};
use ofb::cipher::{KeyIvInit, StreamCipher as _};
use ofb::Ofb;

const KEY_MIN: usize = 32;
const KEY_MAX: usize = 32;
const NONCE_LEN: usize = 16;

/// Key lengths the cipher accepts (anything else is `InvalidLength`).
fn key_ok(len: usize) -> bool {
    len == 32
}

struct Cipher;

impl StreamCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(32)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        if !key_ok(key.len()) {
            return Err(Error::InvalidLength {
                what: "key",
                got: key.len(),
                min: KEY_MIN,
                max: KEY_MAX,
            });
        }
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        let mut c = Ofb::<Camellia256>::new_from_slices(key.as_bytes(), nonce)
            .map_err(|_| Error::Backend("camellia-256-ofb key/iv setup"))?;
        c.try_apply_keystream(data)
            .map_err(|_| Error::InvalidInput("camellia-256-ofb: keystream limit exceeded"))
    }
}

/// Registry constructor. CAMELLIA-256-OFB takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Cipher))
}
