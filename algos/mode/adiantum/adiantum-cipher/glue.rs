//! Adapter: Adiantum (XChaCha12, AES-256, NH, Poly1305): length-preserving tweakable wide-block cipher (Rust glue over existing primitives) -> nextssl `BlockMode`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::range(0, 32);
const BLOCK: usize = 1;
const DATA: Len = Len::range(16, 16777216);

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use poly1305::Poly1305;

const NH_KEY: usize = 1072;

/// XChaCha12 with the nonce `n || 1 || 0...`.
fn stream(key: &[u8], n: &[u8], d: &mut [u8]) -> Result<()> {
    let mut iv = [0u8; 24];
    iv[..n.len()].copy_from_slice(n);
    iv[n.len()] = 1;
    let mut c =
        chacha20::XChaCha12::new_from_slices(key, &iv).map_err(|_| Error::Backend("xchacha12"))?;
    c.apply_keystream(d);
    Ok(())
}

/// Poly1305 without the final addition: the hash value modulo 2^128.
fn poly(r: &[u8], d: &[u8]) -> Result<u128> {
    let mut k = Zeroizing::new([0u8; 32]);
    k[..16].copy_from_slice(r);
    let p = Poly1305::new_from_slice(&k[..]).map_err(|_| Error::Backend("poly1305 key"))?;
    Ok(u128::from_le_bytes(p.compute_unpadded(d).into()))
}

fn w32(b: &[u8]) -> u32 {
    b.iter().rev().fold(0, |v, x| v << 8 | u32::from(*x))
}

/// NH with 4 passes over at most 1024 bytes (a multiple of 16): 32 bytes.
fn nh(key: &[u8], m: &[u8], out: &mut Vec<u8>) {
    for pass in 0..4 {
        let k = &key[16 * pass..];
        let mut s = 0u64;
        for (u, k) in m.chunks_exact(16).zip(k.chunks_exact(16)) {
            let a = |i: usize| {
                u64::from(w32(&u[4 * i..4 * i + 4]).wrapping_add(w32(&k[4 * i..4 * i + 4])))
            };
            s = s
                .wrapping_add(a(0).wrapping_mul(a(2)))
                .wrapping_add(a(1).wrapping_mul(a(3)));
        }
        out.extend_from_slice(&s.to_le_bytes());
    }
}

/// Key 32, tweak 0..=32 bytes, data at least 16 bytes. The last 16 bytes are the right half.
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let mut km = Zeroizing::new([0u8; 64 + NH_KEY]);
    stream(key, &[], &mut km[..])?;
    let (kb, rest) = km.split_at(32);
    let (rt, rest) = rest.split_at(16);
    let (rm, kn) = rest.split_at(16);
    let block = aes::Aes256::new_from_slice(kb).map_err(|_| Error::Backend("AES key"))?;
    let hash = |l: &[u8]| -> Result<u128> {
        let mut t = (l.len() as u128 * 8).to_le_bytes().to_vec();
        t.extend_from_slice(nonce);
        let mut h = Vec::new();
        for c in l.chunks(1024) {
            let mut c = c.to_vec();
            c.resize(c.len().div_ceil(16) * 16, 0);
            nh(kn, &c, &mut h);
        }
        Ok(poly(rt, &t)?.wrapping_add(poly(rm, &h)?))
    };
    let n = input.len() - 16;
    let mut right = [0u8; 16];
    right.copy_from_slice(&input[n..]);
    let right = u128::from_le_bytes(right);
    let (left, last) = out.split_at_mut(n);
    left.copy_from_slice(&input[..n]);
    // m = right + H(left); encryption applies AES to it, decryption starts from the middle value of the other side
    let m = right.wrapping_add(hash(left)?).to_le_bytes();
    let mut b = m.into();
    let r = if op == 0 {
        block.encrypt_block(&mut b);
        stream(key, &b, left)?;
        b.into()
    } else {
        stream(key, &m, left)?;
        block.decrypt_block(&mut b);
        b.into()
    };
    last.copy_from_slice(
        &u128::from_le_bytes(r)
            .wrapping_sub(hash(left)?)
            .to_le_bytes(),
    );
    Ok(())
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
        assert!(vectors.len() >= 33);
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
