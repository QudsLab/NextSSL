//! Adapter: EAX' (EAX-prime) with AES-128, ANSI C12.22 smart metering (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(16);
const NONCE: Len = Len::range(1, 65536);
const AAD: Len = Len::fixed(0);
const TAG: usize = 4;
const DATA: Len = Len::range(0, 16777216);

use aes::cipher::{BlockCipherEncrypt, KeyInit};

type Block = [u8; 16];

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

/// Doubling as in the C12.22 code: byte 0 is the least significant one and gets the reduction.
fn dbl(b: &Block) -> Block {
    let v = u128::from_le_bytes(*b);
    ((v << 1) ^ ((v >> 127) * 0x87)).to_le_bytes()
}

/// CBC-MAC of `d` from the state `s`, the last block masked with `full` or, after 10* padding, with `part`.
fn cmac(c: &aes::Aes128, s: &Block, d: &[u8], full: &Block, part: &Block) -> Block {
    let mut d = d.to_vec();
    let mask = if d.is_empty() || d.len() % 16 != 0 {
        d.push(0x80);
        while d.len() % 16 != 0 {
            d.push(0);
        }
        part
    } else {
        full
    };
    let at = d.len() - 16;
    d[at..].iter_mut().zip(mask).for_each(|(a, b)| *a ^= b);
    let mut s = *s;
    for b in d.chunks_exact(16) {
        s.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
        s = enc(c, &s);
    }
    s
}

/// The nonce is the canonicalized cleartext of the C12.22 message; there is no separate associated data.
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let c = cipher(key)?;
    let d = dbl(&enc(&c, &[0; 16]));
    let q = dbl(&d);
    let n = cmac(&c, &d, nonce, &d, &q);
    let tag = |ct: &[u8]| {
        let mut t = n;
        if !ct.is_empty() {
            xor(&mut t, &cmac(&c, &q, ct, &d, &q));
        }
        t
    };
    let len = if op == 0 {
        input.len()
    } else {
        input.len() - 4
    };
    if op != 0 {
        let t = tag(&input[..len]);
        let diff = t[12..]
            .iter()
            .zip(&input[len..])
            .fold(0, |v, (a, b)| v | (a ^ b));
        if diff != 0 {
            return Err(Error::AuthenticationFailed);
        }
    }
    let mut ctr = n;
    ctr[12] &= 0x7f;
    ctr[14] &= 0x7f;
    let mut i = u128::from_be_bytes(ctr);
    for (o, p) in out[..len].chunks_mut(16).zip(input[..len].chunks(16)) {
        let ks = enc(&c, &i.to_be_bytes());
        for ((o, p), k) in o.iter_mut().zip(p).zip(ks) {
            *o = p ^ k;
        }
        i = i.wrapping_add(1);
    }
    if op == 0 {
        let t = tag(&out[..len]);
        out[len..].copy_from_slice(&t[12..]);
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
