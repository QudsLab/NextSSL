//! Adapter: RustCrypto `belt-kwp` (belt-KWP, STB 34.101.34-2020) -> nextssl `BlockMode`.
//! Key 32 bytes, nonce = the 16-byte wrapping header, cipher block 16 bytes.
//! encrypt = wrap (key data of at least 16 bytes, output is 16 bytes longer); decrypt = unwrap (input of at least 32 bytes).
//! A wrong header or tampered data is `AuthenticationFailed` and no key bytes are released.

use belt_kwp::{BeltKwp, KeyInit, IV_LEN};
use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_LEN: usize = 32;
const BLOCK_LEN: usize = 16;
const PT_MIN: usize = 16;
const CT_MIN: usize = PT_MIN + IV_LEN;

struct Mode;

impl Mode {
    fn setup(&self, key: &SymmetricKey, nonce: &[u8]) -> Result<(BeltKwp, [u8; IV_LEN])> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(IV_LEN).check("nonce", nonce.len())?;
        let kw = BeltKwp::new_from_slice(key.as_bytes())
            .map_err(|_| Error::Backend("belt-kwp key setup"))?;
        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(nonce);
        Ok((kw, iv))
    }
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(IV_LEN)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let (kw, iv) = self.setup(key, nonce)?;
        if pt.len() < PT_MIN {
            return Err(Error::InvalidLength {
                what: "key data",
                got: pt.len(),
                min: PT_MIN,
                max: usize::MAX,
            });
        }
        let mut buf = vec![0u8; pt.len() + IV_LEN];
        let n = kw
            .wrap_key(pt, &iv, &mut buf)
            .map_err(|_| Error::InvalidInput("belt-kwp: cannot wrap this input"))?
            .len();
        buf.truncate(n);
        Ok(buf)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (kw, iv) = self.setup(key, nonce)?;
        if ct.len() < CT_MIN {
            return Err(Error::InvalidLength {
                what: "wrapped key",
                got: ct.len(),
                min: CT_MIN,
                max: usize::MAX,
            });
        }
        let mut buf = Zeroizing::new(vec![0u8; ct.len()]);
        let n = kw
            .unwrap_key(ct, &iv, &mut buf)
            .map_err(|_| Error::AuthenticationFailed)?
            .len();
        buf.truncate(n);
        Ok(buf)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode))
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// Any-length key, so tests can hand the glue wrong sizes.
    fn key(bytes: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(bytes, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn sizes_match_metadata() {
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.key, Some(Len::fixed(KEY_LEN)));
        assert_eq!(s.nonce, Some(Len::fixed(IV_LEN)));
        assert_eq!(s.block, Some(Len::fixed(BLOCK_LEN)));
    }

    #[test]
    fn all_kat_files() {
        let m = new(&Params::new()).unwrap();
        let (mut n, mut bad) = (0, 0);
        let doc = load("stb-kwp.json");
        assert_eq!(doc["algorithm"], "belt-kwp");
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let nonce = unhex(v["nonce_hex"].as_str().unwrap());
            let pt = unhex(v["pt_hex"].as_str().unwrap());
            let ct = unhex(v["ct_hex"].as_str().unwrap());
            assert_eq!(m.encrypt(&k, &nonce, &pt).unwrap(), ct, "encrypt {id}");
            assert_eq!(
                &m.decrypt(&k, &nonce, &ct).unwrap()[..],
                &pt[..],
                "decrypt {id}"
            );
            n += 1;
        }
        for v in doc["invalid"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let nonce = unhex(v["nonce_hex"].as_str().unwrap());
            let ct = unhex(v["ct_hex"].as_str().unwrap());
            assert!(
                matches!(m.decrypt(&k, &nonce, &ct), Err(Error::AuthenticationFailed)),
                "invalid accepted {id}"
            );
            bad += 1;
        }
        assert_eq!((n, bad), (2, 4));
    }

    #[test]
    fn rejects_bad_lengths() {
        let m = new(&Params::new()).unwrap();
        let data = [1u8; 32];
        for bad in [0usize, 16, 31, 33, 64] {
            let r = m.encrypt(&key(&vec![1u8; bad]), &[0u8; IV_LEN], &data);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "key {bad}");
        }
        let k = key(&[9u8; KEY_LEN]);
        for bad in [0usize, 15, 17] {
            let r = m.encrypt(&k, &vec![0u8; bad], &data);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "nonce {bad}");
        }
        for bad in 0..PT_MIN {
            assert!(
                m.encrypt(&k, &[0u8; IV_LEN], &vec![1u8; bad]).is_err(),
                "pt {bad}"
            );
        }
        for bad in 0..CT_MIN {
            assert!(
                m.decrypt(&k, &[0u8; IV_LEN], &vec![1u8; bad]).is_err(),
                "ct {bad}"
            );
        }
    }

    #[test]
    fn round_trip_lengths() {
        let m = new(&Params::new()).unwrap();
        let k = key(&[7u8; KEY_LEN]);
        let iv = [3u8; IV_LEN];
        for len in PT_MIN..=70usize {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let ct = m.encrypt(&k, &iv, &pt).unwrap();
            assert_eq!(ct.len(), len + IV_LEN);
            assert_eq!(&m.decrypt(&k, &iv, &ct).unwrap()[..], &pt[..], "len {len}");
        }
    }
}
