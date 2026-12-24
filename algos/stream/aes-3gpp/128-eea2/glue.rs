//! Adapter: 3GPP 128-EEA2 (TS 33.401 B.1.3: AES-128 in CTR mode) over RustCrypto `ctr` 0.10.1 + `aes` 0.9.4
//! -> nextssl `StreamCipher`. Glue only builds the initial counter block.
//! Key 16 bytes. Nonce 6 bytes: COUNT (u32, big-endian) || BEARER (0..=31) || DIRECTION (0 or 1); values outside
//! those ranges are refused. Counter block T1 = COUNT || BEARER || DIRECTION || 0^26 || 0^64, incremented as a
//! 128-bit big-endian integer. Whole bytes only (bit length = 8 * data length). Unauthenticated: pair with 128-EIA2.

use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher as _};
use ctr::Ctr128BE;
use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 6;

struct Eea2;

impl StreamCipher for Eea2 {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        let count = u32::from_be_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        if nonce[4] > 31 {
            return Err(Error::InvalidInput("128-eea2: BEARER must be 0..=31"));
        }
        if nonce[5] > 1 {
            return Err(Error::InvalidInput("128-eea2: DIRECTION must be 0 or 1"));
        }
        // TS 33.401 B.1.3 / B.2.3: COUNT (32) || BEARER (5) || DIRECTION (1) || 0^26
        let mut pre = [0u8; 8];
        pre[..4].copy_from_slice(&count.to_be_bytes());
        pre[4] = (nonce[4] << 3) | (nonce[5] << 2);
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&pre);
        let mut c = Ctr128BE::<Aes128>::new_from_slices(key.as_bytes(), &iv)
            .map_err(|_| Error::Backend("128-eea2 key/iv setup"))?;
        c.try_apply_keystream(data)
            .map_err(|_| Error::InvalidInput("128-eea2: keystream limit exceeded"))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Eea2))
}

#[cfg(test)]
mod kat_vectors {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 4);
        for v in vectors {
            let key = SymmetricKey::from_bytes(
                &unhex(v["key_hex"].as_str().unwrap()),
                Len::fixed(KEY_LEN),
            )
            .unwrap();
            let mut data = unhex(v["data_hex"].as_str().unwrap());
            c.apply_keystream(&key, &unhex(v["nonce_hex"].as_str().unwrap()), &mut data)
                .unwrap();
            assert_eq!(data, unhex(v["out_hex"].as_str().unwrap()), "{}", v["id"]);
        }
    }

    #[test]
    fn refuses_bad_input() {
        let c = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        assert!(c
            .apply_keystream(&key, &[0, 0, 0, 0, 32, 0], &mut [0u8; 8])
            .is_err());
        assert!(c
            .apply_keystream(&key, &[0, 0, 0, 0, 0, 2], &mut [0u8; 8])
            .is_err());
        assert!(c.apply_keystream(&key, &[0u8; 5], &mut [0u8; 8]).is_err());
    }
}
