//! Adapter: IKEv1 Quick Mode key material expansion (RFC 2409 section 5.5) with HMAC-SHA-1 (Rust glue over existing primitives) -> nextssl `Kdf`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::range(1, 1024);
const NONCE: Len = Len::fixed(0);
const AAD: Len = Len::range(0, 65535);
const OUT: Len = Len::range(1, 5100);

use hmac::{Hmac, KeyInit, Mac as _};

fn prf(key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    let mut m = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(key)
        .map_err(|_| Error::Backend("hmac key"))?;
    for p in parts {
        m.update(p);
    }
    Ok(m.finalize().into_bytes().to_vec())
}

/// Key: SKEYID_d. Info: [g(qm)^xy |] protocol | SPI | Ni_b | Nr_b. K1 = prf(key, info), Ki = prf(key, K(i-1) | info).
fn run(_op: u8, key: &[u8], nonce: &[u8], aad: &[u8], _input: &[u8], out: &mut [u8]) -> Result<()> {
    if !nonce.is_empty() {
        return Err(Error::InvalidInput("IKEv1 key material has no salt"));
    }
    let mut d = Vec::new();
    for o in out.chunks_mut(20) {
        d = prf(key, &[&d, aad])?;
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
