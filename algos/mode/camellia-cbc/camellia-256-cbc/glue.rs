//! Adapter: RustCrypto `cbc` (camellia-256-cbc) -> nextssl `BlockMode`.
//! Key 32 bytes, nonce/IV/tweak 16 bytes, cipher block 16 bytes.

use camellia::Camellia256;
use cbc::cipher::block_padding::{NoPadding, Pkcs7};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_MIN: usize = 32;
const KEY_MAX: usize = 32;
const NONCE_MIN: usize = 16;
const NONCE_MAX: usize = 16;
const BLOCK_LEN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Padding {
    None,
    Pkcs7,
}

/// Key lengths accepted (anything else is `InvalidLength`).
fn key_ok(len: usize) -> bool {
    len == 32
}

struct Mode {
    padding: Padding,
}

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
        let e = cbc::Encryptor::<Camellia256>::new_from_slices(key.as_bytes(), nonce)
            .map_err(|_| Error::Backend("camellia-256-cbc key/iv setup"))?;
        match self.padding {
            Padding::None => {
                if pt.len() % BLOCK_LEN != 0 {
                    return Err(Error::InvalidInput(
                        "camellia-256-cbc: data is not a multiple of 16 bytes (padding = none)",
                    ));
                }
                Ok(e.encrypt_padded_vec::<NoPadding>(pt))
            }
            Padding::Pkcs7 => Ok(e.encrypt_padded_vec::<Pkcs7>(pt)),
        }
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.check(key, nonce)?;
        let d = cbc::Decryptor::<Camellia256>::new_from_slices(key.as_bytes(), nonce)
            .map_err(|_| Error::Backend("camellia-256-cbc key/iv setup"))?;
        let mut buf = Zeroizing::new(ct.to_vec());
        let n = match self.padding {
            Padding::None => {
                if ct.len() % BLOCK_LEN != 0 {
                    return Err(Error::InvalidInput(
                        "camellia-256-cbc: data is not a multiple of 16 bytes (padding = none)",
                    ));
                }
                d.decrypt_padded::<NoPadding>(&mut buf)
                    .map_err(|_| Error::InvalidInput("camellia-256-cbc: bad length"))?
                    .len()
            }
            Padding::Pkcs7 => d
                .decrypt_padded::<Pkcs7>(&mut buf)
                .map_err(|_| Error::InvalidInput("camellia-256-cbc: invalid padding"))?
                .len(),
        };
        buf.truncate(n);
        Ok(buf)
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn BlockMode>> {
    let padding = match params.opt_str("padding")? {
        None | Some("none") => Padding::None,
        Some("pkcs7") => Padding::Pkcs7,
        Some(_) => return Err(Error::ParamOutOfRange("padding")),
    };
    Ok(Box::new(Mode { padding }))
}
