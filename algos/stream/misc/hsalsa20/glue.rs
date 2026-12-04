//! Adapter: RustCrypto `salsa20` `hsalsa` (HSalsa20) -> nextssl `Kdf`.
//!
//! HSalsa20 is the keyed core that turns a 256-bit key and a 128-bit input into a 256-bit subkey
//! (the first step of XSalsa20). No kdf kind fits a bare core exactly, so it is exposed with the shape
//! ikm = key (exactly 32 bytes), salt = none (a non-empty salt is an error), info = the 16-byte input
//! (nonce prefix; exactly 16 bytes), out = exactly 32 bytes. Nothing is truncated, padded or defaulted.
//! This is a building block, not a general-purpose KDF: tier research, root API only.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey, Zeroize};
use salsa20::hsalsa;

const KEY_LEN: usize = 32;
const INFO_LEN: usize = 16;
const OUT_LEN: usize = 32;

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            salt: Some(Len::fixed(0)),
            info: Some(Len::fixed(INFO_LEN)),
            out: Some(Len::fixed(OUT_LEN)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("ikm", ikm.len())?;
        if !salt.is_empty() {
            return Err(Error::InvalidInput("hsalsa20 takes no salt"));
        }
        Len::fixed(INFO_LEN).check("info", info.len())?;
        Len::fixed(OUT_LEN).check("out", out.len())?;
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(ikm.as_bytes());
        let mut i = [0u8; INFO_LEN];
        i.copy_from_slice(info);
        let mut sub = hsalsa::<salsa20::cipher::consts::U10>(&k.into(), &i.into());
        out.copy_from_slice(sub.as_slice());
        k.zeroize();
        sub.as_mut_slice().zeroize();
        Ok(())
    }
}

/// Registry constructor. hsalsa20 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as J;
    use std::path::PathBuf;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex length");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    fn kdf() -> Box<dyn Kdf> {
        new(&Params::new()).unwrap()
    }

    #[test]
    fn sizes_match_metadata() {
        let s = kdf().sizes();
        assert_eq!(s.key, Some(Len::fixed(32)));
        assert_eq!(s.salt, Some(Len::fixed(0)));
        assert_eq!(s.info, Some(Len::fixed(16)));
        assert_eq!(s.out, Some(Len::fixed(32)));
    }

    #[test]
    fn known_answers() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("vectors.json");
        let doc: J = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(doc["algorithm"], "hsalsa20");
        let mut total = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let info = unhex(v["info_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut got = vec![0u8; 32];
            kdf().derive(&k, &[], &info, &mut got).unwrap();
            assert_eq!(got, want, "{id}");
            total += 1;
        }
        assert!(total >= 2, "too few vectors ran: {total}");
    }

    #[test]
    fn rejects_bad_inputs() {
        let k = key(&[1u8; 32]);
        let m = kdf();
        let mut out = [0xAAu8; 32];
        for bad in [0usize, 15, 17, 24] {
            assert!(
                matches!(
                    m.derive(&k, &[], &vec![0u8; bad], &mut out),
                    Err(Error::InvalidLength { .. })
                ),
                "info {bad}"
            );
        }
        for bad in [0usize, 16, 31, 33] {
            assert!(
                matches!(
                    m.derive(&key(&vec![1u8; bad]), &[], &[0u8; 16], &mut out),
                    Err(Error::InvalidLength { .. })
                ),
                "key {bad}"
            );
        }
        for bad in [0usize, 16, 31, 33, 64] {
            let mut o = vec![0xAAu8; bad];
            assert!(
                matches!(
                    m.derive(&k, &[], &[0u8; 16], &mut o),
                    Err(Error::InvalidLength { .. })
                ),
                "out {bad}"
            );
            assert!(o.iter().all(|&b| b == 0xAA), "output written on error");
        }
        assert!(m.derive(&k, b"x", &[0u8; 16], &mut out).is_err(), "salt");
        assert!(out.iter().all(|&b| b == 0xAA), "output written on error");
    }
}
