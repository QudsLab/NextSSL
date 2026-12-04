//! Adapter: RustCrypto `hmac` + `belt-hash` (HMAC over BelT-hash, STB 34.101.47-2017, Belarus) -> nextssl `Mac`.
//!
//! HMAC (RFC 2104 construction) over the BelT hash (STB 34.101.31, 32-byte block, 32-byte output).
//! Key: 1..=268435456 bytes (empty key refused). Tag: exactly 32 bytes (no truncation offered).
//! Verification is constant time (trait default over `ct_eq`).
use belt_hash::BeltHash;
use hmac::{Hmac, KeyInit, Mac as _};
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey, Zeroize};

const KEY_MIN: usize = 1;
const KEY_MAX: usize = 268435456;
const TAG_FIXED: usize = 32;

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY_MIN, KEY_MAX)),
            tag: Some(Len::fixed(TAG_FIXED)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(KEY_MIN, KEY_MAX).check("key", key.len())?;
        Len::fixed(TAG_FIXED).check("tag", out.len())?;
        let mut mac = <Hmac<BeltHash> as KeyInit>::new_from_slice(key.as_bytes())
            .map_err(|_| Error::Backend("belt-hmac key setup"))?;
        mac.update(data);
        let mut full = mac.finalize().into_bytes();
        out.copy_from_slice(full.as_slice());
        full.as_mut_slice().zeroize();
        Ok(())
    }
}

/// Registry constructor. HMAC-BelT takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Error;
    use serde_json::Value as J;
    use std::path::PathBuf;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex length");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn load(name: &str) -> J {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    fn key(bytes: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(bytes, Len::range(0, usize::MAX)).unwrap()
    }

    fn mac() -> Box<dyn Mac> {
        new(&Params::new()).unwrap()
    }

    #[test]
    fn sizes_match_metadata() {
        let s = mac().sizes();
        assert_eq!(s.key, Some(Len::range(1, 268435456)));
        assert_eq!(s.tag, Some(Len::fixed(32)));
    }

    #[test]
    fn known_answers() {
        let doc = load("stb.json");
        assert_eq!(doc["algorithm"], "belt-hmac");
        let mut total = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let m = mac();
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let data = unhex(v["data_hex"].as_str().unwrap());
            let want = unhex(v["tag_hex"].as_str().unwrap());
            let mut got = vec![0u8; want.len()];
            m.tag(&k, &data, &mut got).unwrap();
            assert_eq!(got, want, "{id}");
            assert!(m.verify(&k, &data, &want).unwrap(), "{id}");
            for pos in 0..want.len() {
                let mut bad = want.clone();
                bad[pos] ^= 0x80;
                assert!(!m.verify(&k, &data, &bad).unwrap(), "{id} bitflip {pos}");
            }
            let mut other = data.clone();
            other.push(0);
            assert!(!m.verify(&k, &other, &want).unwrap(), "{id} other data");
            total += 1;
        }
        assert!(total >= 3, "too few vectors ran: {total}");
    }

    #[test]
    fn rejects_bad_lengths() {
        let m = mac();
        let k = key(&[1u8; 32]);
        for bad in [0, 8, 16, 31, 33, 64] {
            let mut out = vec![0xAAu8; bad];
            assert!(
                matches!(m.tag(&k, b"x", &mut out), Err(Error::InvalidLength { .. })),
                "tag {bad}"
            );
            assert!(out.iter().all(|&b| b == 0xAA), "output written on error");
        }
        assert!(
            matches!(
                m.tag(&key(&[]), b"x", &mut [0u8; 32]),
                Err(Error::InvalidLength { .. })
            ),
            "empty key"
        );
    }
}
