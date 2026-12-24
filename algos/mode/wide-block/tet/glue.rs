//! Adapter: TET (Halevi, CRYPTO 2007) with AES-128: tweakable wide-block encryption of 16 bytes or more (Rust glue over existing primitives) -> nextssl `BlockMode`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::range(1, 64);
const BLOCK: usize = 1;
const DATA: Len = Len::range(16, 1048576);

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

/// Multiplication by u in GF(2^128) (x^128 + x^7 + x^2 + x + 1), big-endian.
fn dbl(b: &Block) -> Block {
    let v = u128::from_be_bytes(*b);
    ((v << 1) ^ ((v >> 127) * 0x87)).to_be_bytes()
}

/// Product in GF(2^128) = GF(2)[x] / (x^128 + x^7 + x^2 + x + 1), big-endian, with masks instead of branches.
fn mul(a: u128, b: u128) -> u128 {
    let (mut r, mut a) = (0u128, a);
    for i in 0..128 {
        r ^= a & 0u128.wrapping_sub((b >> i) & 1);
        a = (a << 1) ^ ((a >> 127) * 0x87);
    }
    r
}

/// a^(2^128 - 2)
fn inv(mut a: u128) -> u128 {
    let mut r = 1;
    for _ in 1..128 {
        a = mul(a, a);
        r = mul(r, a);
    }
    r
}

/// PRF_K(L, T) of section 3.3; T has at least one byte.
fn prf(c: &aes::Aes128, l: u128, t: &[u8]) -> u128 {
    let mut x = enc(c, &l.to_be_bytes());
    let mut v = [0u8; 16];
    let n = t.len().div_ceil(16);
    for q in t.chunks(16).take(n - 1) {
        for (a, b) in v.iter_mut().zip(q) {
            *a ^= b;
        }
        v = enc(c, &v);
    }
    let last = &t[16 * (n - 1)..];
    if last.len() < 16 {
        x = dbl(&x);
    }
    xor(&mut v, &pad(last).to_be_bytes());
    xor(&mut v, &x);
    u128::from_be_bytes(enc(c, &v))
}

/// A partial block with 10* padding; whole blocks stay as they are.
fn pad(p: &[u8]) -> u128 {
    let mut b = [0u8; 16];
    b[..p.len()].copy_from_slice(p);
    if p.len() < 16 {
        b[p.len()] = 0x80;
    }
    u128::from_be_bytes(b)
}

/// Key = K1 (hashing) || K2 (ECB layer), nonce = tweak. The paper leaves the byte order open: big-endian, alpha = x.
/// Decryption is the exact inverse of the encryption of figure 2 (a partial block enters its hash multiplied by sigma).
fn run(op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let (c1, c2) = (cipher(&key[..16])?, cipher(&key[16..])?);
    let m = input.len() / 16;
    // tau: the first PRF value with sigma = 1 + tau + ... + tau^m != 0
    let (mut i, mut tau, mut sigma) = (0u128, 0u128, 0u128);
    while sigma == 0 {
        tau = prf(&c1, 0, &i.to_be_bytes());
        sigma = (0..m).fold(1, |s, _| mul(s, tau) ^ 1);
        i += 1;
    }
    let beta = prf(&c1, 8 * input.len() as u128, nonce);
    let si = inv(sigma);
    let sum = |v: &[u128]| v.iter().fold(0, |s, x| mul(s ^ x, tau));
    let part = |t: &[u8]| if t.is_empty() { 0 } else { pad(t) };
    let mut v: Vec<u128> = input.chunks_exact(16).map(pad).collect();
    let mut tail = input[16 * m..].to_vec();
    let mask = |v: &mut [u128]| {
        let mut b = beta;
        for x in v {
            *x ^= b;
            b = mul(b, 2);
        }
    };
    let hash = |v: &mut [u128], tail: &[u8]| {
        let s = if op == 0 {
            mul(sum(v), si) ^ part(tail)
        } else {
            sum(v) ^ mul(part(tail), sigma)
        };
        for x in v {
            *x ^= s;
        }
    };
    hash(&mut v, &tail);
    mask(&mut v);
    let f = |x: u128| {
        let b = x.to_be_bytes();
        u128::from_be_bytes(if op == 0 { enc(&c2, &b) } else { dec(&c2, &b) })
    };
    for x in &mut v {
        *x = f(*x);
    }
    if !tail.is_empty() {
        for (t, k) in tail.iter_mut().zip(v[m - 1].to_be_bytes()) {
            *t ^= k;
        }
        v[m - 1] = f(v[m - 1]);
    }
    mask(&mut v);
    hash(&mut v, &tail);
    for (o, x) in out.chunks_exact_mut(16).zip(&v) {
        o.copy_from_slice(&x.to_be_bytes());
    }
    out[16 * m..].copy_from_slice(&tail);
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
