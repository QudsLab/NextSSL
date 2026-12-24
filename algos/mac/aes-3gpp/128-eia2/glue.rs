//! Adapter: 3GPP 128-EIA2 (TS 33.401 B.2.3: AES-128-CMAC, MAC = first 32 bits) over RustCrypto `cmac` 0.8.0 +
//! `aes` 0.9.4 -> nextssl `Mac`. Glue only builds the message prefix and truncates.
//! Key 16 bytes, tag 4 bytes. Data = COUNT (u32, big-endian) || BEARER (0..=31) || DIRECTION (0 or 1) || message;
//! CMAC input = COUNT || BEARER || DIRECTION || 0^26 || message. Whole bytes only (bit length = 8 * message length).

use aes::Aes128;
use cmac::{Cmac, KeyInit, Mac as _};
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey, Zeroize};

const KEY_LEN: usize = 16;
const HDR_LEN: usize = 6;
const TAG_LEN: usize = 4;

struct Eia2;

impl Mac for Eia2 {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            block: Some(Len::fixed(HDR_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        Len::range(HDR_LEN, usize::MAX).check("data", data.len())?;
        let count = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if data[4] > 31 {
            return Err(Error::InvalidInput("128-eia2: BEARER must be 0..=31"));
        }
        if data[5] > 1 {
            return Err(Error::InvalidInput("128-eia2: DIRECTION must be 0 or 1"));
        }
        // TS 33.401 B.1.3 / B.2.3: COUNT (32) || BEARER (5) || DIRECTION (1) || 0^26
        let mut pre = [0u8; 8];
        pre[..4].copy_from_slice(&count.to_be_bytes());
        pre[4] = (data[4] << 3) | (data[5] << 2);
        let mut mac = <Cmac<Aes128> as KeyInit>::new_from_slice(key.as_bytes())
            .map_err(|_| Error::Backend("128-eia2 key setup"))?;
        mac.update(&pre);
        mac.update(&data[HDR_LEN..]);
        let mut full = mac.finalize().into_bytes();
        out.copy_from_slice(&full.as_slice()[..TAG_LEN]);
        full.as_mut_slice().zeroize();
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Eia2))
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
        let m = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 3);
        for v in vectors {
            let key = SymmetricKey::from_bytes(
                &unhex(v["key_hex"].as_str().unwrap()),
                Len::fixed(KEY_LEN),
            )
            .unwrap();
            let mut tag = [0u8; TAG_LEN];
            m.tag(&key, &unhex(v["msg_hex"].as_str().unwrap()), &mut tag)
                .unwrap();
            assert_eq!(
                tag.to_vec(),
                unhex(v["tag_hex"].as_str().unwrap()),
                "{}",
                v["id"]
            );
        }
    }

    #[test]
    fn refuses_bad_input() {
        let m = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        assert!(m
            .tag(&key, &[0, 0, 0, 0, 32, 0, 1], &mut [0u8; TAG_LEN])
            .is_err());
        assert!(m
            .tag(&key, &[0, 0, 0, 0, 0, 2, 1], &mut [0u8; TAG_LEN])
            .is_err());
        assert!(m
            .tag(&key, &[0u8; HDR_LEN - 1], &mut [0u8; TAG_LEN])
            .is_err());
        assert!(m.tag(&key, &[0u8; HDR_LEN], &mut [0u8; 3]).is_err());
    }
}
