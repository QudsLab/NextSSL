//! Adapter: CMS Triple-DES key wrap (RFC 3217 section 3): one 24-byte Triple-DES key (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(24);
const NONCE: Len = Len::fixed(8);
const AAD: Len = Len::fixed(0);
const TAG: usize = 16;
const DATA: Len = Len::fixed(24);

use des::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use sha1::Digest;
use subtle::ConstantTimeEq;

const IV2: [u8; 8] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];

fn cbc(c: &des::TdesEde3, mut iv: [u8; 8], enc: bool, d: &mut [u8]) {
    for p in d.chunks_exact_mut(8) {
        let mut b = [0u8; 8];
        b.copy_from_slice(p);
        let from = b;
        if enc {
            b.iter_mut().zip(&iv).for_each(|(x, y)| *x ^= y);
            let mut x = b.into();
            c.encrypt_block(&mut x);
            iv = x.into();
            p.copy_from_slice(&iv);
        } else {
            let mut x = b.into();
            c.decrypt_block(&mut x);
            p.iter_mut()
                .zip(x.iter().zip(&iv))
                .for_each(|(o, (x, y))| *o = x ^ y);
            iv = from;
        }
    }
}

/// CBC(IV, text | SHA-1(text)[..8]), IV in front, all bytes reversed, CBC again with the fixed IV.
fn wrap(c: &des::TdesEde3, iv: [u8; 8], text: &[u8], out: &mut [u8]) {
    out[..8].copy_from_slice(&iv);
    out[8..8 + text.len()].copy_from_slice(text);
    out[8 + text.len()..].copy_from_slice(&sha1::Sha1::digest(text)[..8]);
    cbc(c, iv, true, &mut out[8..]);
    out.reverse();
    cbc(c, IV2, true, out);
}

/// Returns the IV and the text, or `AuthenticationFailed` when the checksum does not match.
fn unwrap(c: &des::TdesEde3, input: &[u8]) -> Result<([u8; 8], Zeroizing<Vec<u8>>)> {
    let mut d = Zeroizing::new(input.to_vec());
    cbc(c, IV2, false, &mut d);
    d.reverse();
    let mut iv = [0u8; 8];
    iv.copy_from_slice(&d[..8]);
    cbc(c, iv, false, &mut d[8..]);
    let n = d.len() - 8;
    if !bool::from(sha1::Sha1::digest(&d[8..n])[..8].ct_eq(&d[n..])) {
        return Err(Error::AuthenticationFailed);
    }
    d.truncate(n);
    d.drain(..8);
    Ok((iv, d))
}

/// Nonce: the random IV (recovered on open and compared). Text: the 24-byte key; every byte must have odd parity.
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let c = des::TdesEde3::new_from_slice(key).map_err(|_| Error::Backend("Triple-DES key"))?;
    let odd = |k: &[u8]| k.iter().all(|b| b.count_ones() % 2 == 1);
    if op == 0 {
        if !odd(input) {
            return Err(Error::InvalidInput(
                "the wrapped Triple-DES key must have odd parity",
            ));
        }
        let mut iv = [0u8; 8];
        iv.copy_from_slice(nonce);
        wrap(&c, iv, input, out);
    } else {
        let (iv, d) = unwrap(&c, input)?;
        if iv != nonce || !odd(&d) {
            return Err(Error::AuthenticationFailed);
        }
        out.copy_from_slice(&d);
    }
    Ok(())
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
        assert!(vectors.len() >= 12);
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
