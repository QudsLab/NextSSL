//! Adapter: EWCDM (Cogliati, Seurin, CRYPTO 2016) with AES-128 and GHASH (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::fixed(48);
const OUT: Len = Len::fixed(16);
const DATA: Len = Len::range(16, 16777216);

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

use ghash::universal_hash::UniversalHash;

/// Key: K1 || K2 || hash key (16 bytes each). Data: nonce (16) || message. Tag = E_K2(E_K1(N) ^ N ^ GHASH(message, length)).
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let (n, m) = input
        .split_first_chunk::<16>()
        .ok_or(Error::InvalidInput("the data starts with a 16-byte nonce"))?;
    let hk: Block = key[32..]
        .try_into()
        .map_err(|_| Error::Backend("hash key"))?;
    let mut g = ghash::GHash::new(&hk.into());
    g.update_padded(m);
    g.update(&[(8 * m.len() as u128).to_be_bytes().into()]);
    let mut x = enc(&cipher(&key[..16])?, n);
    xor(&mut x, n);
    xor(&mut x, &g.finalize().into());
    out.copy_from_slice(&enc(&cipher(&key[16..32])?, &x));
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
