//! Adapter: `zuc` crate `eia3::Eia3Mac` (3GPP 128-EIA3 on ZUC-128) -> nextssl `Mac`.
//!
//! Key 16 bytes, tag 4 bytes (the 32-bit MAC, big-endian as 3GPP writes it). Data = COUNT (u32, big-endian) ||
//! BEARER (0..=31) || DIRECTION (0 or 1) || message. BEARER and DIRECTION outside their range are rejected: the
//! upstream would mask them silently. Whole bytes only (bit length = 8 * message length), as 128-eea3.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};
use zuc::eia3::Eia3Mac;

const KEY_LEN: usize = 16;
const HDR_LEN: usize = 6;
const TAG_LEN: usize = 4;

struct Eia3;

impl Mac for Eia3 {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            block: Some(Len::fixed(HDR_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        let k = key.as_bytes();
        Len::fixed(KEY_LEN).check("key", k.len())?;
        Len::range(HDR_LEN, usize::MAX)
            .check("data (COUNT || BEARER || DIRECTION || message)", data.len())?;
        let (hdr, msg) = data.split_at(HDR_LEN);
        let count = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let (bearer, direction) = (hdr[4], hdr[5]);
        if bearer > 31 {
            return Err(Error::InvalidInput("128-eia3: bearer must be 0..=31"));
        }
        if direction > 1 {
            return Err(Error::InvalidInput("128-eia3: direction must be 0 or 1"));
        }
        let bitlen = msg
            .len()
            .checked_mul(8)
            .ok_or(Error::InvalidInput("128-eia3: message too long"))?;
        let mut ik = [0u8; KEY_LEN];
        ik.copy_from_slice(k);
        let mac = Eia3Mac::compute(count, bearer, direction, &ik, msg, bitlen);
        ik.fill(0);
        out.copy_from_slice(&mac.to_be_bytes());
        Ok(())
    }
}

/// Registry constructor. This algorithm takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Eia3))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn kat() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("kat.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let m = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let mut out = [0u8; TAG_LEN];
            m.tag(
                &key(&unhex(v["key_hex"].as_str().unwrap())),
                &unhex(v["msg_hex"].as_str().unwrap()),
                &mut out,
            )
            .unwrap();
            assert_eq!(
                out.to_vec(),
                unhex(v["tag_hex"].as_str().unwrap()),
                "{}",
                v["id"]
            );
            n += 1;
        }
        assert!(n >= 3, "too few vectors ran: {n}");
    }

    #[test]
    fn rejects_bad_header_and_lengths() {
        let m = new(&Params::new()).unwrap();
        let k = key(&[1u8; KEY_LEN]);
        let mut out = [0u8; TAG_LEN];
        assert!(m.tag(&k, &[0, 0, 0, 0, 32, 0], &mut out).is_err());
        assert!(m.tag(&k, &[0, 0, 0, 0, 0, 2], &mut out).is_err());
        assert!(m.tag(&k, &[0u8; HDR_LEN - 1], &mut out).is_err());
        assert!(m.tag(&k, &[0u8; HDR_LEN], &mut [0u8; TAG_LEN + 1]).is_err());
        assert!(m
            .tag(&key(&[1u8; KEY_LEN - 1]), &[0u8; HDR_LEN], &mut out)
            .is_err());
        m.tag(&k, &[0u8; HDR_LEN], &mut out).unwrap();
    }
}
