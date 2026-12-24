//! Adapter: PMAC_Plus with AES-128 (Yasuda, CRYPTO 2011) (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::fixed(48);
const OUT: Len = Len::fixed(16);
const DATA: Len = Len::range(0, 16777216);

use aes::cipher::{BlockCipherEncrypt, KeyInit};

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

/// Multiplication by u in GF(2^128) (x^128 + x^7 + x^2 + x + 1), big-endian.
fn dbl(b: &Block) -> Block {
    let v = u128::from_be_bytes(*b);
    ((v << 1) ^ ((v >> 127) * 0x87)).to_be_bytes()
}

/// The bytes of a short last block followed by 0x80 and zeros.
fn padded(p: &[u8]) -> Block {
    let mut b = [0u8; 16];
    b[..p.len()].copy_from_slice(p);
    b[p.len()] = 0x80;
    b
}

/// Key: K1 || K2 || K3 (16 bytes each). Y_i = E1(M_i ^ 2^i L ^ 4^i L'), tag = E2(sum Y_i) ^ E3(sum 2^(l-i) Y_i).
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let c = cipher(&key[..16])?;
    let mut one = [0u8; 16];
    one[15] = 1;
    let (mut l1, mut l2) = (enc(&c, &[0; 16]), enc(&c, &one));
    let (mut s, mut t) = ([0u8; 16], [0u8; 16]);
    let (full, rest) = blocks(input);
    for b in full.iter().chain([&padded(rest)]) {
        l1 = dbl(&l1);
        l2 = dbl(&dbl(&l2));
        let mut x = *b;
        xor(&mut x, &l1);
        xor(&mut x, &l2);
        let y = enc(&c, &x);
        xor(&mut s, &y);
        t = dbl(&t);
        xor(&mut t, &y);
    }
    let mut r = enc(&cipher(&key[16..32])?, &s);
    xor(&mut r, &enc(&cipher(&key[32..])?, &t));
    out.copy_from_slice(&r);
    Ok(())
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            tag: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        KEY.check("key", key.len())?;
        DATA.check("data", data.len())?;
        OUT.check("tag", out.len())?;
        run(0, key.as_bytes(), &[], &[], data, out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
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
            let m = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["tag_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.tag(&key(&k), &m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
