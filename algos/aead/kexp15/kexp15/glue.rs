//! Adapter: KExp15/KImp15 key export with Kuznyechik (RFC 9189 section 8.2.1, R 1323565.1.017-2018) (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(64);
const NONCE: Len = Len::fixed(8);
const AAD: Len = Len::fixed(0);
const TAG: usize = 16;
const DATA: Len = Len::range(1, 4096);

use cmac::{Cmac, Mac};
use kuznyechik::cipher::{BlockCipherEncrypt, KeyInit};
use subtle::ConstantTimeEq;

fn mac(key: &[u8], iv: &[u8], d: &[u8]) -> Result<[u8; 16]> {
    let mut m = <Cmac<kuznyechik::Kuznyechik> as KeyInit>::new_from_slice(key)
        .map_err(|_| Error::Backend("cmac key"))?;
    m.update(iv);
    m.update(d);
    Ok(m.finalize().into_bytes().into())
}

/// CTR of GOST R 34.13-2015: the counter block starts as iv || 0.
fn ctr(key: &[u8], iv: &[u8], d: &mut [u8]) -> Result<()> {
    let c =
        kuznyechik::Kuznyechik::new_from_slice(key).map_err(|_| Error::Backend("cipher key"))?;
    let mut n = [0u8; 16];
    n[..iv.len()].copy_from_slice(iv);
    for (i, p) in d.chunks_mut(16).enumerate() {
        n[8..].copy_from_slice(&(i as u64).to_be_bytes());
        let mut b = n.into();
        c.encrypt_block(&mut b);
        p.iter_mut().zip(b.iter()).for_each(|(x, y)| *x ^= y);
    }
    Ok(())
}

/// Key: K_MAC (32) || K_ENC (32). Output: CTR(K_ENC, iv, S | CMAC(K_MAC, iv | S)).
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let (km, ke) = key.split_at(32);
    let n = input.len();
    if op == 0 {
        out[..n].copy_from_slice(input);
        out[n..].copy_from_slice(&mac(km, nonce, input)?);
        ctr(ke, nonce, out)
    } else {
        let mut d = Zeroizing::new(input.to_vec());
        ctr(ke, nonce, &mut d)?;
        let (s, t) = d.split_at(n - 16);
        if !bool::from(mac(km, nonce, s)?[..].ct_eq(t)) {
            return Err(Error::AuthenticationFailed);
        }
        out.copy_from_slice(s);
        Ok(())
    }
}

struct Impl;

impl Aead for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        AAD.check("aad", aad.len())?;
        DATA.check("data", pt.len())?;
        let mut out = vec![0u8; pt.len() + TAG];
        run(0, key.as_bytes(), nonce, aad, pt, &mut out)?;
        Ok(out)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        AAD.check("aad", aad.len())?;
        let n = ct
            .len()
            .checked_sub(TAG)
            .ok_or(Error::AuthenticationFailed)?;
        DATA.check("data", n)?;
        let mut out = Zeroizing::new(vec![0u8; n]);
        run(1, key.as_bytes(), nonce, aad, ct, &mut out)?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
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
        assert!(!vectors.is_empty());
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["nonce_hex"].as_str().unwrap());
            let a = unhex(v["aad_hex"].as_str().unwrap());
            let m = unhex(v["pt_hex"].as_str().unwrap());
            let want = unhex(v["ct_hex"].as_str().unwrap());
            let g = c.seal(&key(&k), &n, &a, &m).unwrap();
            assert_eq!(
                &c.open(&key(&k), &n, &a, &want).unwrap()[..],
                &m[..],
                "{} open",
                v["id"]
            );
            let mut bad = want.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(c.open(&key(&k), &n, &a, &bad).is_err());
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
