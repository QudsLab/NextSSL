//! Adapter: CCM* of IEEE 802.15.4 with AES-128 at security level 6 (encryption, 64-bit MIC, 13-byte nonce) (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(16);
const NONCE: Len = Len::fixed(13);
const AAD: Len = Len::range(0, 65279);
const TAG: usize = 8;
const DATA: Len = Len::range(0, 65535);

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use subtle::ConstantTimeEq;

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

/// Flags || nonce || 16-bit value (set_iv of the source, L = 2).
fn iv(flags: u8, nonce: &[u8], v: u16) -> Block {
    let mut b = [0u8; 16];
    b[0] = flags;
    b[1..14].copy_from_slice(nonce);
    b[14..].copy_from_slice(&v.to_be_bytes());
    b
}

/// CBC-MAC of B_0, the length-prefixed associated data and the message, then masked with the key stream block 0.
fn mic(c: &aes::Aes128, nonce: &[u8], m: &[u8], a: &[u8]) -> Result<Block> {
    let len = |n: usize| {
        u16::try_from(n).map_err(|_| Error::InvalidInput("CCM* takes less than 65536 bytes"))
    };
    let mut x = enc(
        c,
        &iv(
            u8::from(!a.is_empty()) << 6 | 3 << 3 | 1,
            nonce,
            len(m.len())?,
        ),
    );
    let mut head = Vec::new();
    if !a.is_empty() {
        head.extend(len(a.len())?.to_be_bytes());
        head.extend(a);
    }
    for d in head.chunks(16).chain(m.chunks(16)) {
        x.iter_mut().zip(d).for_each(|(x, d)| *x ^= d);
        x = enc(c, &x);
    }
    xor(&mut x, &enc(c, &iv(1, nonce, 0)));
    Ok(x)
}

fn run(op: u8, key: &[u8], nonce: &[u8], aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let c = cipher(key)?;
    let n = input.len().min(out.len());
    let mut m = Zeroizing::new(input[..n].to_vec());
    let tag = if op == 0 {
        Some(mic(&c, nonce, &m, aad)?)
    } else {
        None
    };
    for (i, b) in (1u16..).zip(m.chunks_mut(16)) {
        let k = enc(&c, &iv(1, nonce, i));
        b.iter_mut().zip(k).for_each(|(b, k)| *b ^= k);
    }
    if let Some(t) = tag {
        out[n..].copy_from_slice(&t[..TAG]);
    } else if !bool::from(mic(&c, nonce, &m, aad)?[..TAG].ct_eq(&input[n..])) {
        return Err(Error::AuthenticationFailed);
    }
    out[..n].copy_from_slice(&m);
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
        assert!(vectors.len() >= 24);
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
