//! Adapter: CMC (Halevi, Rogaway: CBC-Mask-CBC) with AES-128 (Rust glue over existing primitives) -> nextssl `BlockMode`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::fixed(16);
const BLOCK: usize = 16;
const DATA: Len = Len::range(32, 16777216);

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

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

fn dec(c: &aes::Aes128, b: &Block) -> Block {
    let mut x = (*b).into();
    c.decrypt_block(&mut x);
    x.into()
}

fn block(d: &[u8], i: usize) -> Block {
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[16 * i..16 * i + 16]);
    b
}

/// Multiplication by u in GF(2^128) (x^128 + x^7 + x^2 + x + 1), big-endian.
fn dbl(b: &Block) -> Block {
    let v = u128::from_be_bytes(*b);
    ((v << 1) ^ ((v >> 127) * 0x87)).to_be_bytes()
}

/// Key: K (16) || tweak key (16). The two passes are the same in both directions, with the block cipher inverted.
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let (bc, tk) = (cipher(&key[..16])?, cipher(&key[16..])?);
    let f = |b: &Block| if op == 0 { enc(&bc, b) } else { dec(&bc, b) };
    let t = enc(&tk, &block(nonce, 0));
    let m = input.len() / 16;
    // first pass: X_i = f(input_i ^ prev), with prev = X_(i-1) when encrypting and input side chaining when decrypting
    let mut x = Vec::with_capacity(m);
    let mut prev = if op == 0 { t } else { [0; 16] };
    for j in 0..m {
        let mut b = block(input, j);
        if op != 0 && j == 0 {
            xor(&mut b, &t);
        }
        xor(&mut b, &prev);
        prev = f(&b);
        x.push(prev);
    }
    let mut mask = x[0];
    xor(&mut mask, &x[m - 1]);
    let mask = dbl(&mask);
    for b in &mut x {
        xor(b, &mask);
    }
    x.reverse();
    let mut prev = if op == 0 { [0; 16] } else { t };
    for (j, (o, b)) in out.chunks_exact_mut(16).zip(&x).enumerate() {
        let mut y = f(b);
        xor(&mut y, &prev);
        if op == 0 && j == 0 {
            xor(&mut y, &t);
        }
        prev = *b;
        o.copy_from_slice(&y);
    }
    Ok(())
}

fn check(key: &SymmetricKey, nonce: &[u8], len: usize) -> Result<()> {
    KEY.check("key", key.len())?;
    NONCE.check("nonce", nonce.len())?;
    DATA.check("data", len)?;
    if len % BLOCK != 0 {
        return Err(Error::InvalidInput(
            "the data length must be a multiple of the block size",
        ));
    }
    Ok(())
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
        assert!(vectors.len() >= 12);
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
