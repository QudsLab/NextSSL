//! Adapter: Lion (Anderson, Biham, FSE 1996): wide-block cipher from SHA-1 and RC4 (Rust glue over existing primitives) -> nextssl `BlockMode`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(2, 40);
const NONCE: Len = Len::fixed(0);
const BLOCK: usize = 1;
const DATA: Len = Len::range(41, 1048576);

use rc4::{KeyInit, StreamCipher};
use sha1::{Digest, Sha1};

/// R ^= RC4(L ^ K_i).
fn stream(l: &[u8], k: &[u8], r: &mut [u8]) -> Result<()> {
    let mut x = [0u8; 20];
    x.copy_from_slice(l);
    x.iter_mut().zip(k).for_each(|(a, b)| *a ^= b);
    let mut c = <rc4::Rc4 as KeyInit>::new_from_slice(&x).map_err(|_| Error::Backend("rc4 key"))?;
    c.apply_keystream(r);
    Ok(())
}

/// The two halves of the key are used zero-extended to 20 bytes; the left part of the block is one SHA-1 output long.
fn run(op: u8, key: &[u8], _nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    if key.len() % 2 != 0 {
        return Err(Error::InvalidInput("the key must have an even length"));
    }
    let (k1, k2) = key.split_at(key.len() / 2);
    let (first, last) = if op == 0 { (k1, k2) } else { (k2, k1) };
    out.copy_from_slice(input);
    let (l, r) = out.split_at_mut(20);
    stream(l, first, r)?;
    let h = Sha1::digest(&*r);
    l.iter_mut().zip(h).for_each(|(a, b)| *a ^= b);
    stream(l, last, r)
}

fn check(key: &SymmetricKey, nonce: &[u8], len: usize) -> Result<()> {
    KEY.check("key", key.len())?;
    NONCE.check("nonce", nonce.len())?;
    DATA.check("data", len)
}

struct Impl;

impl BlockMode for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            block: Some(Len::fixed(BLOCK)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        check(key, nonce, pt.len())?;
        let mut out = vec![0u8; pt.len()];
        run(0, key.as_bytes(), nonce, &[], pt, &mut out)?;
        Ok(out)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check(key, nonce, ct.len())?;
        let mut out = Zeroizing::new(vec![0u8; ct.len()]);
        run(1, key.as_bytes(), nonce, &[], ct, &mut out)?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Impl))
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
        SymmetricKey::from_bytes(b, Len::fixed(b.len())).unwrap()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 13);
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["nonce_hex"].as_str().unwrap());
            let m = unhex(v["pt_hex"].as_str().unwrap());
            let want = unhex(v["ct_hex"].as_str().unwrap());
            let g = c.encrypt(&key(&k), &n, &m).unwrap();
            assert_eq!(
                &c.decrypt(&key(&k), &n, &want).unwrap()[..],
                &m[..],
                "{} decrypt",
                v["id"]
            );
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
