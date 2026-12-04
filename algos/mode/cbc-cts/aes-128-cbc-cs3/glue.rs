//! Adapter: RustCrypto `cts` (CBC-CS3, AES-128) -> nextssl `BlockMode`.
//! Key 16 bytes, IV 16 bytes (a fresh random IV per message is the caller's job), data at least one block (16 bytes)
//! and any length from there (no padding: ciphertext length equals plaintext length).
//! CBC-CS3 as defined in NIST SP 800-38A Addendum (Oct 2010). This is the variant of RFC 3962 (Kerberos 5 AES): the last two blocks are always swapped.

use aes::Aes128;
use cts::{Decrypt, Encrypt, KeyIvInit};
use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const BLOCK_LEN: usize = 16;

struct Mode;

impl Mode {
    fn check(&self, key: &SymmetricKey, nonce: &[u8], data: &[u8]) -> Result<()> {
        Len::fixed(16).check("key", key.len())?;
        Len::fixed(16).check("nonce", nonce.len())?;
        if data.len() < BLOCK_LEN {
            return Err(Error::InvalidInput(
                "aes-128-cbc-cs3: data must be at least one block (16 bytes)",
            ));
        }
        Ok(())
    }
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(16)),
            nonce: Some(Len::fixed(16)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.check(key, nonce, pt)?;
        let e = cts::CbcCs3::<Aes128>::new_from_slices(key.as_bytes(), nonce)
            .map_err(|_| Error::Backend("aes-128-cbc-cs3 key/iv setup"))?;
        let mut out = pt.to_vec();
        e.encrypt(&mut out)
            .map_err(|_| Error::InvalidInput("aes-128-cbc-cs3: encryption failed"))?;
        Ok(out)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.check(key, nonce, ct)?;
        let d = cts::CbcCs3::<Aes128>::new_from_slices(key.as_bytes(), nonce)
            .map_err(|_| Error::Backend("aes-128-cbc-cs3 key/iv setup"))?;
        let mut buf = Zeroizing::new(ct.to_vec());
        d.decrypt(&mut buf)
            .map_err(|_| Error::InvalidInput("aes-128-cbc-cs3: decryption failed"))?;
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
        assert_eq!(s.key, Some(Len::fixed(16)));
        assert_eq!(s.nonce, Some(Len::fixed(16)));
        assert_eq!(s.block, Some(Len::fixed(BLOCK_LEN)));
    }

    #[test]
    fn all_kat_files() {
        let m = new(&Params::new()).unwrap();
        let mut n = 0;
        let doc = load("rfc3962-cs3.json");
        assert_eq!(doc["algorithm"], "aes-128-cbc-cs3");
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
        assert_eq!(n, 6, "KAT count");
    }

    #[test]
    fn rejects_bad_lengths() {
        let m = new(&Params::new()).unwrap();
        let data = [1u8; 32];
        for bad in [0usize, 15, 17, 24, 32] {
            let r = m.encrypt(&key(&vec![1u8; bad]), &[0u8; 16], &data);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "key {bad}");
        }
        let k = key(&[9u8; 16]);
        for bad in [0usize, 15, 17] {
            let r = m.encrypt(&k, &vec![0u8; bad], &data);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "nonce {bad}");
        }
        for bad in 0..BLOCK_LEN {
            assert!(
                m.encrypt(&k, &[0u8; 16], &vec![1u8; bad]).is_err(),
                "short pt {bad}"
            );
            assert!(
                m.decrypt(&k, &[0u8; 16], &vec![1u8; bad]).is_err(),
                "short ct {bad}"
            );
        }
    }

    #[test]
    fn round_trip_all_lengths() {
        let m = new(&Params::new()).unwrap();
        let k = key(&[7u8; 16]);
        let iv = [3u8; 16];
        for len in 16..=70usize {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let ct = m.encrypt(&k, &iv, &pt).unwrap();
            assert_eq!(ct.len(), len);
            assert_eq!(&m.decrypt(&k, &iv, &ct).unwrap()[..], &pt[..], "len {len}");
        }
    }
}
