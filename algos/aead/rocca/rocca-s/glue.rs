//! Adapter: jedisct1 `rocca` 0.3.2 (Rocca-S, draft-nakano-rocca-s) -> nextssl `Aead`. Glue only.
//! Key 32 bytes, nonce 16 bytes, tag 32 bytes. Output of `seal` is `ciphertext || tag`.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};
use rocca::Rocca;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 16;
const TAG_LEN: usize = 32;

struct Cipher;

fn parts(key: &SymmetricKey, nonce: &[u8]) -> Result<(Zeroizing<[u8; KEY_LEN]>, [u8; NONCE_LEN])> {
    Len::fixed(KEY_LEN).check("key", key.len())?;
    Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
    let k = Zeroizing::new(
        <[u8; KEY_LEN]>::try_from(key.as_bytes()).map_err(|_| Error::Backend("key"))?,
    );
    let n = <[u8; NONCE_LEN]>::try_from(nonce).map_err(|_| Error::Backend("nonce"))?;
    Ok((k, n))
}

impl Aead for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let (k, n) = parts(key, nonce)?;
        let (mut c, tag) = Rocca::new(&n, &k).encrypt(pt, aad);
        c.extend_from_slice(&tag);
        Ok(c)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (k, n) = parts(key, nonce)?;
        Len::range(TAG_LEN, usize::MAX).check("ciphertext", ct.len())?;
        let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
        let tag = <[u8; TAG_LEN]>::try_from(tag).map_err(|_| Error::Backend("tag"))?;
        let pt = Rocca::new(&n, &k)
            .decrypt(body, &tag, aad)
            .map_err(|_| Error::AuthenticationFailed)?;
        Ok(Zeroizing::new(pt))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(Cipher))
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
        assert!(vectors.len() >= 6);
        for v in vectors {
            let h = |k: &str| unhex(v[k].as_str().unwrap());
            let key = SymmetricKey::from_bytes(&h("key_hex"), Len::fixed(KEY_LEN)).unwrap();
            let ct = c
                .seal(&key, &h("nonce_hex"), &h("aad_hex"), &h("pt_hex"))
                .unwrap();
            assert_eq!(ct, h("ct_hex"), "{}", v["id"]);
            assert_eq!(
                &c.open(&key, &h("nonce_hex"), &h("aad_hex"), &ct).unwrap()[..],
                &h("pt_hex")[..]
            );
            let mut bad = ct.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(c.open(&key, &h("nonce_hex"), &h("aad_hex"), &bad).is_err());
        }
    }

    #[test]
    fn refuses_bad_input() {
        let c = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        assert!(c.seal(&key, &[0u8; 12], b"", b"x").is_err());
        assert!(c
            .open(&key, &[0u8; NONCE_LEN], b"", &[0u8; TAG_LEN - 1])
            .is_err());
        let short = SymmetricKey::from_bytes(&[1u8; 16], Len::fixed(16)).unwrap();
        assert!(c.seal(&short, &[0u8; NONCE_LEN], b"", b"x").is_err());
    }
}
