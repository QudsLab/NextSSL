//! Adapter: ACPKM key meshing with Kuznyechik (R 1323565.1.017-2018) (Rust glue over existing primitives) -> nextssl `Kdf`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::fixed(0);
const AAD: Len = Len::fixed(0);
const OUT: Len = Len::range(1, 32768);

use kuznyechik::cipher::{BlockCipherEncrypt, KeyInit};

/// out = K2 || K3 || ..., K_(i+1) = E(K_i, D1) || E(K_i, D2) with D = 0x80..0x9f.
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    _input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(key);
    for o in out.chunks_mut(32) {
        let c = kuznyechik::Kuznyechik::new_from_slice(&k[..])
            .map_err(|_| Error::Backend("cipher key"))?;
        for (i, b) in k.chunks_exact_mut(16).enumerate() {
            let mut d = [0u8; 16];
            for (x, v) in d.iter_mut().zip(0x80 + 16 * i as u8..) {
                *x = v;
            }
            let mut d = d.into();
            c.encrypt_block(&mut d);
            b.copy_from_slice(&d);
        }
        o.copy_from_slice(&k[..o.len()]);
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
