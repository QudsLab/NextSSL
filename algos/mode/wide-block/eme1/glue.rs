//! Adapter: EME (Halevi, Rogaway: ECB-Mix-ECB) with AES (Rust glue over existing primitives) -> nextssl `BlockMode`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(16, 32);
const NONCE: Len = Len::fixed(16);
const BLOCK: usize = 16;
const DATA: Len = Len::range(16, 2048);

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

type Block = [u8; 16];

enum Aes {
    K128(Box<aes::Aes128>),
    K192(Box<aes::Aes192>),
    K256(Box<aes::Aes256>),
}

fn cipher(key: &[u8]) -> Result<Aes> {
    let bad = |_| Error::InvalidLength {
        what: "key",
        got: key.len(),
        min: 16,
        max: 32,
    };
    Ok(match key.len() {
        16 => Aes::K128(Box::new(aes::Aes128::new_from_slice(key).map_err(bad)?)),
        24 => Aes::K192(Box::new(aes::Aes192::new_from_slice(key).map_err(bad)?)),
        _ => Aes::K256(Box::new(aes::Aes256::new_from_slice(key).map_err(bad)?)),
    })
}

fn enc(c: &Aes, b: &Block) -> Block {
    let mut x = (*b).into();
    match c {
        Aes::K128(c) => c.encrypt_block(&mut x),
        Aes::K192(c) => c.encrypt_block(&mut x),
        Aes::K256(c) => c.encrypt_block(&mut x),
    }
    x.into()
}

fn dec(c: &Aes, b: &Block) -> Block {
    let mut x = (*b).into();
    match c {
        Aes::K128(c) => c.decrypt_block(&mut x),
        Aes::K192(c) => c.decrypt_block(&mut x),
        Aes::K256(c) => c.decrypt_block(&mut x),
    }
    x.into()
}

fn xor(a: &mut Block, b: &Block) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

fn block(d: &[u8], i: usize) -> Block {
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[16 * i..16 * i + 16]);
    b
}

/// Multiplication by 2, little-endian byte order (multByTwo of eme.go).
fn dbl(b: &Block) -> Block {
    let v = u128::from_le_bytes(*b);
    ((v << 1) ^ ((v >> 127) * 0x87)).to_le_bytes()
}

/// Transform() of eme.go, step by step.
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let bc = cipher(key)?;
    let f = |b: &Block| if op == 0 { enc(&bc, b) } else { dec(&bc, b) };
    let t = block(nonce, 0);
    let m = input.len() / 16;
    let mut l = enc(&bc, &[0; 16]);
    let mut table = Vec::with_capacity(m);
    let mut c = Vec::with_capacity(m);
    let mut mp = t;
    for j in 0..m {
        l = dbl(&l);
        table.push(l);
        let mut x = block(input, j);
        xor(&mut x, &l);
        c.push(f(&x));
        xor(&mut mp, &c[j]);
    }
    let mc = f(&mp);
    let mut mm = mp;
    xor(&mut mm, &mc);
    let mut c1 = mc;
    xor(&mut c1, &t);
    for x in &mut c[1..] {
        mm = dbl(&mm);
        xor(x, &mm);
        xor(&mut c1, x);
    }
    c[0] = c1;
    for ((o, x), l) in out.chunks_exact_mut(16).zip(&c).zip(&table) {
        let mut y = f(x);
        xor(&mut y, l);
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
        assert!(vectors.len() >= 16);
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
