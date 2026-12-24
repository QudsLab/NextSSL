//! Adapter: XECBC-MAC, the stateful-sender XECB authentication mode of Gligor and Donescu, with AES-128 (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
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

/// Key = K (16) || K' (16) || counter (16; a new one for every message, the Mac trait has no nonce argument).
/// y0 = F_K(ctr), z0 = F_K'(y0), w = XOR of F_K(x_i + i * y0) over the blocks and the last block z0. A short last block gets
/// 10* padding; a message of whole blocks uses the complement of z0, as the paper does for its XCBC-XOR modes.
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let (c, c2) = (cipher(&key[..16])?, cipher(&key[16..32])?);
    let mut ctr = [0u8; 16];
    ctr.copy_from_slice(&key[32..]);
    let y0 = enc(&c, &ctr);
    let mut z0 = enc(&c2, &y0);
    let y0 = u128::from_be_bytes(y0);
    let (mut b, rest) = blocks(input);
    if b.is_empty() || !rest.is_empty() {
        let mut p = [0u8; 16];
        p[..rest.len()].copy_from_slice(rest);
        p[rest.len()] = 0x80;
        b.push(p);
    } else {
        z0 = z0.map(|v| !v);
    }
    b.push(z0);
    let (mut s, mut w) = (0u128, [0u8; 16]);
    for x in &b {
        s = s.wrapping_add(y0);
        let e = enc(&c, &u128::from_be_bytes(*x).wrapping_add(s).to_be_bytes());
        xor(&mut w, &e);
    }
    out.copy_from_slice(&w);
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
