//! Adapter: IACBC (Jutla, Eurocrypt 2001): integrity-aware CBC with AES-128 (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::fixed(16);
const AAD: Len = Len::fixed(0);
const TAG: usize = 16;
const DATA: Len = Len::range(0, 16777216);

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use subtle::ConstantTimeEq;

type Block = [u8; 16];

/// Whole blocks and the rest.
fn blocks(d: &[u8]) -> (Vec<Block>, &[u8]) {
    let c = d.chunks_exact(16);
    let rest = c.remainder();
    (c.filter_map(|x| x.try_into().ok()).collect(), rest)
}

fn cipher(key: &[u8]) -> Result<aes::Aes128> {
    aes::Aes128::new_from_slice(key).map_err(|_| Error::Backend("AES key"))
}

fn enc(c: &aes::Aes128, b: &Block) -> Block {
    let mut x = (*b).into();
    c.encrypt_block(&mut x);
    x.into()
}

fn xor(a: &mut Block, b: &Block) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

fn dec(c: &aes::Aes128, b: &Block) -> Block {
    let mut x = (*b).into();
    c.decrypt_block(&mut x);
    x.into()
}

/// S_i = E_K2(r + 1 + i), r as a little-endian integer (incr_block of the source).
fn offset(c: &aes::Aes128, r: u128, i: u128) -> Block {
    enc(c, &r.wrapping_add(1 + i).to_le_bytes())
}

/// Key = K1 || K2, nonce = the random block r (sent as C_0 = E_K1(r) in the paper; the caller keeps r here). Whole blocks only.
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    if input.len() % 16 != 0 {
        return Err(if op == 0 {
            Error::InvalidInput("the plaintext must be whole 16-byte blocks")
        } else {
            Error::AuthenticationFailed
        });
    }
    let (c1, c2) = (cipher(&key[..16])?, cipher(&key[16..])?);
    let mut r = [0u8; 16];
    r.copy_from_slice(nonce);
    let r = u128::from_le_bytes(r);
    let n = input.len().min(out.len());
    let (body, _) = blocks(&input[..n]);
    let mut sum = [0u8; 16];
    let mut prev = enc(&c1, &r.to_le_bytes());
    for ((i, b), o) in (1u128..).zip(&body).zip(out.chunks_exact_mut(16)) {
        let s = offset(&c2, r, i);
        let mut x = *b;
        if op == 0 {
            xor(&mut sum, &x);
            xor(&mut x, &prev);
            prev = enc(&c1, &x);
            x = prev;
            xor(&mut x, &s);
        } else {
            xor(&mut x, &s);
            let c = x;
            x = dec(&c1, &c);
            xor(&mut x, &prev);
            prev = c;
            xor(&mut sum, &x);
        }
        o.copy_from_slice(&x);
    }
    let mut t = sum;
    xor(&mut t, &prev);
    let mut t = enc(&c1, &t);
    xor(&mut t, &offset(&c2, r, 0));
    if op == 0 {
        out[n..].copy_from_slice(&t);
    } else if !bool::from(t.ct_eq(&input[n..])) {
        return Err(Error::AuthenticationFailed);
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
