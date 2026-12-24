//! Adapter: Strumok (DSTU 8845:2019), 256-bit or 512-bit key (Rust glue over existing primitives) -> nextssl `StreamCipher`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(32, 64);
const NONCE: Len = Len::fixed(32);
const DATA: Len = Len::range(0, 16777216);

use cipher::{KeyIvInit, StreamCipher as Apply};

/// 32-byte keys select Strumok-256, 64-byte keys Strumok-512.
fn run(_op: u8, key: &[u8], nonce: &[u8], _aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    fn go<C: KeyIvInit + Apply>(key: &[u8], nonce: &[u8], out: &mut [u8]) -> Result<()> {
        let mut c = C::new_from_slices(key, nonce).map_err(|_| Error::Backend("strumok key"))?;
        c.apply_keystream(out);
        Ok(())
    }
    out.copy_from_slice(input);
    match key.len() {
        32 => go::<dstu8845::Dstu8845_256>(key, nonce, out),
        64 => go::<dstu8845::Dstu8845_512>(key, nonce, out),
        _ => Err(Error::InvalidInput("the key is 32 or 64 bytes")),
    }
}

struct Impl;

impl StreamCipher for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        DATA.check("data", data.len())?;
        let input = Zeroizing::new(data.to_vec());
        run(0, key.as_bytes(), nonce, &[], &input, data)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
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
        assert!(vectors.len() >= 8);
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["nonce_hex"].as_str().unwrap());
            let m = unhex(v["data_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = m.clone();
            c.apply_keystream(&key(&k), &n, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
