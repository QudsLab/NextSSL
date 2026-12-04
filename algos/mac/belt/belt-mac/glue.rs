//! Adapter: RustCrypto `belt-mac` 0.2.0 (BelT-MAC, STB 34.101.31-2020 section 6.4, Belarus) -> nextssl `Mac`.
//!
//! Key: exactly 32 bytes (BelT is a 256-bit cipher; any other length is refused, never padded).
//! Tag: exactly 8 bytes, the 64-bit MAC the standard defines. The crate computes the full 16-byte
//! block; the standard output is its leftmost 8 bytes (what the STB annex A vectors show).
//! Verification is constant time (trait default over `ct_eq`).
use belt_mac::{BeltMac, KeyInit, Mac as _};
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey, Zeroize};

const KEY_FIXED: usize = 32;
const TAG_FIXED: usize = 8;

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_FIXED)),
            tag: Some(Len::fixed(TAG_FIXED)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_FIXED).check("key", key.len())?;
        Len::fixed(TAG_FIXED).check("tag", out.len())?;
        let mut mac = <BeltMac as KeyInit>::new_from_slice(key.as_bytes())
            .map_err(|_| Error::Backend("belt-mac key setup"))?;
        mac.update(data);
        let mut full = mac.finalize().into_bytes();
        out.copy_from_slice(&full.as_slice()[..TAG_FIXED]);
        full.as_mut_slice().zeroize();
        Ok(())
    }
}

/// Registry constructor. BelT-MAC takes no parameters.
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
        assert_eq!(s.key, Some(Len::fixed(32)));
        assert_eq!(s.tag, Some(Len::fixed(8)));
    }

    #[test]
    fn known_answers() {
        let doc = load("stb.json");
        assert_eq!(doc["algorithm"], "belt-mac");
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
        assert!(total >= 2, "too few vectors ran: {total}");
    }

    #[test]
    fn rejects_bad_lengths() {
        let m = mac();
        let k = key(&[1u8; 32]);
        for bad in [0, 7, 9, 16, 64] {
            let mut out = vec![0xAAu8; bad];
            assert!(
                matches!(m.tag(&k, b"x", &mut out), Err(Error::InvalidLength { .. })),
                "tag {bad}"
            );
            assert!(out.iter().all(|&b| b == 0xAA), "output written on error");
        }
        for bad in [0usize, 16, 31, 33, 64] {
            assert!(
                matches!(
                    m.tag(&key(&vec![1u8; bad]), b"x", &mut [0u8; 8]),
                    Err(Error::InvalidLength { .. })
                ),
                "key {bad}"
            );
        }
    }
}
