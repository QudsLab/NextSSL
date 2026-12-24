//! Adapter: MacDES (ISO/IEC 9797-1 MAC algorithm 4 with DES, padding method 3) (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::fixed(16);
const OUT: Len = Len::fixed(8);
const DATA: Len = Len::range(1, 16777216);

use des::cipher::{BlockCipherEncrypt, KeyInit};

fn enc(key: &[u8], b: [u8; 8]) -> Result<[u8; 8]> {
    let c = des::Des::new_from_slice(key).map_err(|_| Error::Backend("DES key"))?;
    let mut x = b.into();
    c.encrypt_block(&mut x);
    Ok(x.into())
}

/// Key: K (8) || K' (8); K'' = K' ^ F0F0F0F0F0F0F0F0. The first block (data length in bits) is encrypted under K and K'',
/// the other blocks are chained under K, the end is encrypted under K'.
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let (k, k2) = key.split_at(8);
    let k3: Vec<u8> = k2.iter().map(|b| b ^ 0xf0).collect();
    let mut h = enc(&k3, enc(k, (8 * input.len() as u64).to_be_bytes())?)?;
    for c in input.chunks(8) {
        for (x, y) in h.iter_mut().zip(c) {
            *x ^= y;
        }
        h = enc(k, h)?;
    }
    out.copy_from_slice(&enc(k2, h)?);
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
