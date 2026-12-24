//! Adapter: jedisct1 `hctr2-rs` 0.11.3 (`Hctr2_256`, HCTR2 length-preserving tweakable wide-block encryption over
//! AES-256) -> nextssl `BlockMode`. Glue only.
//! Key 32 bytes, nonce = the tweak, 0 to 4096 bytes (HCTR2 takes any tweak length; NextSSL bounds it), data 16 bytes
//! to `MAX_INPUT_LEN`, any length (no padding, no expansion). NOT authenticated: pair with a MAC.
//! Note: the upstream keeps the hash key h and mask l in plain arrays that are not zeroized on drop (the AES key
//! schedules are, through the `aes` zeroize feature).

use hctr2_rs::Hctr2_256 as H;
use nextssl_core::{
    check_len, BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing, MAX_INPUT_LEN,
};

const KEY_LEN: usize = 32;
const TWEAK_MAX: usize = 4096;
const BLOCK_LEN: usize = 16;

struct Mode;

fn check(key: &SymmetricKey, nonce: &[u8], len: usize) -> Result<()> {
    Len::fixed(KEY_LEN).check("key", key.len())?;
    Len::range(0, TWEAK_MAX).check("nonce", nonce.len())?;
    check_len("data", len, BLOCK_LEN, MAX_INPUT_LEN)
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::range(0, TWEAK_MAX)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        check(key, nonce, pt.len())?;
        let mut out = vec![0u8; pt.len()];
        H::new(key.as_bytes())
            .encrypt(pt, nonce, &mut out)
            .map_err(|_| Error::InvalidInput("aes-256-hctr2: invalid input"))?;
        Ok(out)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check(key, nonce, ct.len())?;
        let mut out = Zeroizing::new(vec![0u8; ct.len()]);
        H::new(key.as_bytes())
            .decrypt(ct, nonce, &mut out)
            .map_err(|_| Error::InvalidInput("aes-256-hctr2: invalid input"))?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode))
}

#[cfg(test)]
mod kat_vectors {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let m = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 30);
        for v in vectors {
            let key = SymmetricKey::from_bytes(
                &unhex(v["key_hex"].as_str().unwrap()),
                Len::fixed(KEY_LEN),
            )
            .unwrap();
            let (n, pt, ct) = (
                unhex(v["nonce_hex"].as_str().unwrap()),
                unhex(v["pt_hex"].as_str().unwrap()),
                unhex(v["ct_hex"].as_str().unwrap()),
            );
            assert_eq!(m.encrypt(&key, &n, &pt).unwrap(), ct, "{}", v["id"]);
            assert_eq!(
                &m.decrypt(&key, &n, &ct).unwrap()[..],
                &pt[..],
                "{}",
                v["id"]
            );
        }
    }

    #[test]
    fn refuses_bad_input() {
        let m = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        assert!(m.encrypt(&key, &[], &[0u8; 15]).is_err());
        assert!(m.encrypt(&key, &[0u8; TWEAK_MAX + 1], &[0u8; 16]).is_err());
        let short = SymmetricKey::from_bytes(&[1u8; 8], Len::fixed(8)).unwrap();
        assert!(m.encrypt(&short, &[], &[0u8; 16]).is_err());
    }
}
