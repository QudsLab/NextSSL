//! Adapter: NTLMv2 proof (NTProofStr of MS-NLMP: HMAC-MD5 over MD4 of the password) (Rust glue over existing primitives) -> nextssl `Kdf`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::range(1, 512);
const NONCE: Len = Len::range(0, 1024);
const AAD: Len = Len::range(8, 65535);
const OUT: Len = Len::fixed(16);

use hmac::{Hmac, KeyInit, Mac as _};

fn prf(key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    let mut m =
        <Hmac<md5::Md5> as KeyInit>::new_from_slice(key).map_err(|_| Error::Backend("hmac key"))?;
    for p in parts {
        m.update(p);
    }
    Ok(m.finalize().into_bytes().to_vec())
}

/// Key: password in UTF-16LE. Salt: upper-case user name || domain, UTF-16LE. Info: server challenge (8) || client blob.
fn run(_op: u8, key: &[u8], nonce: &[u8], aad: &[u8], _input: &[u8], out: &mut [u8]) -> Result<()> {
    use md4::Digest as _;
    let nt = md4::Md4::digest(key);
    let k = prf(&nt, &[nonce])?;
    out.copy_from_slice(&prf(&k, &[aad])?);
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
        assert!(vectors.len() >= 13);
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
