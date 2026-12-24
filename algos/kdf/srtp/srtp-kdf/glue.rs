//! Adapter: SRTP key derivation (RFC 3711 section 4.3, AES-CM PRF) (Rust glue over existing primitives) -> nextssl `Kdf`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::range(16, 32);
const NONCE: Len = Len::fixed(14);
const AAD: Len = Len::fixed(7);
const OUT: Len = Len::range(1, 1048576);

use aes::cipher::{BlockCipherEncrypt, KeyInit};

fn stream<C: BlockCipherEncrypt<BlockSize = aes::cipher::consts::U16>>(
    c: &C,
    iv: &[u8; 16],
    out: &mut [u8],
) {
    for (i, o) in out.chunks_mut(16).enumerate() {
        let mut b = *iv;
        b[14..].copy_from_slice(&(i as u16).to_be_bytes());
        let mut x = b.into();
        c.encrypt_block(&mut x);
        o.copy_from_slice(&x[..o.len()]);
    }
}

/// Key: master key. Salt: 14-byte master salt. Info: label (1 byte) || r (6 bytes, index DIV key derivation rate).
fn run(_op: u8, key: &[u8], nonce: &[u8], aad: &[u8], _input: &[u8], out: &mut [u8]) -> Result<()> {
    let mut iv = [0u8; 16];
    iv[..14].copy_from_slice(nonce);
    for (x, y) in iv[7..14].iter_mut().zip(aad) {
        *x ^= y;
    }
    let bad = |_| Error::InvalidLength {
        what: "key",
        got: key.len(),
        min: 16,
        max: 32,
    };
    match key.len() {
        16 => stream(&aes::Aes128::new_from_slice(key).map_err(bad)?, &iv, out),
        24 => stream(&aes::Aes192::new_from_slice(key).map_err(bad)?, &iv, out),
        _ => stream(&aes::Aes256::new_from_slice(key).map_err(bad)?, &iv, out),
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
        assert!(vectors.len() >= 35);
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
