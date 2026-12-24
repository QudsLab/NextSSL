//! Adapter: OpenSSL EVP_BytesToKey with MD5 and one iteration (`openssl enc -md md5`) (Rust glue over existing primitives) -> nextssl `Kdf`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::range(1, 1024);
const NONCE: Len = Len::range(0, 8);
const AAD: Len = Len::fixed(0);
const OUT: Len = Len::range(1, 1024);

use md5::{Digest, Md5};

/// Salt: empty or 8 bytes. D_i = MD5(D_(i-1) || password || salt).
fn run(_op: u8, key: &[u8], nonce: &[u8], aad: &[u8], _input: &[u8], out: &mut [u8]) -> Result<()> {
    if !matches!(nonce.len(), 0 | 8) || !aad.is_empty() {
        return Err(Error::InvalidInput(
            "the salt is empty or 8 bytes and there is no info",
        ));
    }
    let mut d = Vec::new();
    for o in out.chunks_mut(16) {
        d = Md5::new()
            .chain_update(&d)
            .chain_update(key)
            .chain_update(nonce)
            .finalize()
            .to_vec();
        o.copy_from_slice(&d[..o.len()]);
    }
    Ok(())
}

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            salt: Some(NONCE),
            info: Some(AAD),
            out: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        KEY.check("key", ikm.len())?;
        NONCE.check("salt", salt.len())?;
        AAD.check("info", info.len())?;
        OUT.check("out", out.len())?;
        run(0, ikm.as_bytes(), salt, info, &[], out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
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
            let n = unhex(v["salt_hex"].as_str().unwrap());
            let a = unhex(v["info_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.derive(&key(&k), &n, &a, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
