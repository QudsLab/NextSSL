//! Adapter: RustCrypto `blake2` keyed mode (BLAKE2b-MAC, BLAKE2 specification section 2.5) -> nextssl `Mac`.
//!
//! Key 1..=64 bytes (the unkeyed mode, key length 0, is refused: use the hash). Tag exactly
//! 64 bytes: BLAKE2's digest length is a parameter of the hash, so shorter tags are not prefixes
//! and are not offered.

use blake2::digest::{KeyInit, Mac as _};
use blake2::Blake2bMac512;
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, Stream, SymmetricKey, Zeroize};

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, 64)),
            tag: Some(Len::fixed(64)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, 64).check("key", key.len())?;
        Len::fixed(64).check("tag", out.len())?;
        let mut mac = <Blake2bMac512 as KeyInit>::new_from_slice(key.as_bytes())
            .map_err(|_| Error::Backend("BLAKE2b-MAC key setup"))?;
        mac.update(data);
        let mut full = mac.finalize().into_bytes();
        out.copy_from_slice(full.as_slice());
        full.as_mut_slice().zeroize();
        Ok(())
    }

    fn start(&self, key: &SymmetricKey) -> Result<Box<dyn Stream>> {
        Len::range(1, 64).check("key", key.len())?;
        let mac = <Blake2bMac512 as KeyInit>::new_from_slice(key.as_bytes())
            .map_err(|_| Error::Backend("BLAKE2b-MAC key setup"))?;
        Ok(Box::new(St(mac)))
    }
}

/// Incremental state: the upstream's own `update` / `finalize`.
struct St(Blake2bMac512);

impl Stream for St {
    fn update(&mut self, data: &[u8]) -> Result<()> {
        self.0.update(data);
        Ok(())
    }

    fn finish(self: Box<Self>, out: &mut [u8]) -> Result<()> {
        Len::fixed(64).check("tag", out.len())?;
        let mut full = self.0.finalize().into_bytes();
        out.copy_from_slice(full.as_slice());
        full.as_mut_slice().zeroize();
        Ok(())
    }
}

/// Registry constructor. BLAKE2b-MAC takes no parameters.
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

    fn make(_v: &J) -> Box<dyn Mac> {
        new(&Params::new()).unwrap()
    }

    fn mac() -> Box<dyn Mac> {
        make(&J::Null)
    }

    #[test]
    fn sizes_match_metadata() {
        let s = mac().sizes();
        assert_eq!(s.key, Some(Len::range(1, 64)));
        assert_eq!(s.tag, Some(Len::fixed(64)));
    }

    #[test]
    fn known_answers() {
        let mut total = 0;
        let file = "blake2-kat.json";
        let doc = load(file);
        assert_eq!(doc["algorithm"], "blake2b-mac");
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let m = make(v);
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
            // Different data is rejected (unless the key is degenerate and the tag is data-independent).
            let mut other = data.clone();
            other.push(0);
            let mut alt = vec![0u8; want.len()];
            m.tag(&k, &other, &mut alt).unwrap();
            if alt != want {
                assert!(!m.verify(&k, &other, &want).unwrap(), "{id}");
            }
            total += 1;
        }
        assert!(total >= 256, "too few vectors ran: {total}");
    }

    #[test]
    fn rejects_bad_lengths() {
        let m = mac();
        let k = key(&[1u8; 32]);
        for bad in [0, 63, 65] {
            let mut out = vec![0xAAu8; bad];
            assert!(
                matches!(m.tag(&k, b"x", &mut out), Err(Error::InvalidLength { .. })),
                "tag {bad}"
            );
            assert!(out.iter().all(|&b| b == 0xAA), "output written on error");
            assert!(
                matches!(
                    m.verify(&k, b"x", &vec![0u8; bad]),
                    Err(Error::InvalidLength { .. })
                ),
                "verify tag {bad}"
            );
        }
        for bad in [0, 65] {
            assert!(
                matches!(
                    m.tag(&key(&vec![1u8; bad]), b"x", &mut [0u8; 64]),
                    Err(Error::InvalidLength { .. })
                ),
                "key {bad}"
            );
        }
    }
}
