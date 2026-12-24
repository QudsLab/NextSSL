//! Adapter: TMAC with AES-128 (Kurosawa, Iwata: two-key CBC-MAC) (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::fixed(32);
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

/// Key: K1 (16) || K2 (16). The last block is masked with K2*u when it is whole, with K2 when it was padded.
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let (full, rest) = blocks(input);
    let (head, last) = match (full.split_last(), rest.is_empty()) {
        (Some((l, h)), true) => (h, Some(l)),
        _ => (&full[..], None),
    };
    let c = cipher(&key[..16])?;
    let mut k2 = [0u8; 16];
    k2.copy_from_slice(&key[16..]);
    let mut h = [0u8; 16];
    for b in head {
        xor(&mut h, b);
        h = enc(&c, &h);
    }
    if let Some(l) = last {
        xor(&mut h, l);
        k2 = dbl(&k2);
    } else {
        xor(&mut h, &padded(rest));
    }
    xor(&mut h, &k2);
    out.copy_from_slice(&enc(&c, &h));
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
