//! Adapter: XCBCC, the stateful-sender XCBC encryption mode of Gligor and Donescu, with AES-128 (Rust glue over existing primitives) -> nextssl `BlockMode`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::fixed(16);
const BLOCK: usize = 16;
const DATA: Len = Len::range(0, 16777216);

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

/// Key = K (16) || K' (16), nonce = the 16-byte counter: r0 = F_K(ctr), z0 = F_K'(r0), z_i = F_K(x_i ^ z_(i-1)),
/// y_i = z_i + i * r0 modulo 2^128 (big-endian). Whole blocks only.
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    if input.len() % 16 != 0 {
        return Err(Error::InvalidInput("the data must be whole 16-byte blocks"));
    }
    let (c, c2) = (cipher(&key[..16])?, cipher(&key[16..])?);
    let mut ctr = [0u8; 16];
    ctr.copy_from_slice(nonce);
    let r0 = enc(&c, &ctr);
    let mut z = enc(&c2, &r0);
    let r0 = u128::from_be_bytes(r0);
    let mut s = 0u128;
    for (b, o) in input.chunks_exact(16).zip(out.chunks_exact_mut(16)) {
        s = s.wrapping_add(r0);
        let mut x = [0u8; 16];
        x.copy_from_slice(b);
        if op == 0 {
            xor(&mut x, &z);
            z = enc(&c, &x);
            o.copy_from_slice(&u128::from_be_bytes(z).wrapping_add(s).to_be_bytes());
        } else {
            let zi = u128::from_be_bytes(x).wrapping_sub(s).to_be_bytes();
            x = dec(&c, &zi);
            xor(&mut x, &z);
            z = zi;
            o.copy_from_slice(&x);
        }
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
