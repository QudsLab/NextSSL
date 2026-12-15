//! Adapter: SP 800-108r1 section 4.4, KDF using KMAC256 (`tiny-keccak`) -> nextssl `Kdf`.
//! Glue only, no crypto logic: the derived key is `KMAC256(K = ikm, X = info (context), L = output length, S = salt (label))`.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};
use tiny_keccak::{Hasher, Kmac};

const IKM_MAX: usize = 1 << 20;
const SALT_MAX: usize = 1 << 16;
const INFO_MAX: usize = 1 << 20;
const OUT_MAX: usize = 1 << 20;

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, IKM_MAX)),
            salt: Some(Len::range(0, SALT_MAX)),
            info: Some(Len::range(0, INFO_MAX)),
            out: Some(Len::range(1, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, IKM_MAX).check("ikm", ikm.len())?;
        Len::range(0, SALT_MAX).check("salt", salt.len())?;
        Len::range(0, INFO_MAX).check("info", info.len())?;
        if out.is_empty() {
            return Err(Error::InvalidLength {
                what: "out",
                got: 0,
                min: 1,
                max: OUT_MAX,
            });
        }
        Len::range(1, OUT_MAX).check("out", out.len())?;
        let mut mac = Kmac::v256(ikm.as_bytes(), salt);
        mac.update(info);
        mac.finalize(out);
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// NIST ACVP-Server KDF-KMAC-Sp800-108r1 sample vectors, the KMAC-256 group (kat/acvp.json): label is the
    /// KMAC customization string S (salt here), context the input X (info here).
    #[test]
    #[cfg_attr(miri, ignore)]
    fn acvp_vectors() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/acvp.json")).unwrap();
        let h = |v: &serde_json::Value, k: &str| hex(v[k].as_str().unwrap());
        let kdf = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let key = SymmetricKey::from_bytes(&h(v, "key_hex"), Len::range(1, IKM_MAX)).unwrap();
            let mut out = vec![0u8; v["out_len"].as_u64().unwrap() as usize];
            kdf.derive(&key, &h(v, "label_hex"), &h(v, "context_hex"), &mut out)
                .unwrap();
            assert_eq!(out, h(v, "want_hex"), "tcId {}", v["tcId"]);
            n += 1;
        }
        assert_eq!(n, 50, "ACVP vector count");
    }

    #[test]
    fn rejects_bad_lengths() {
        let kdf = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; 32], Len::range(1, IKM_MAX)).unwrap();
        assert!(kdf.derive(&key, b"", b"", &mut []).is_err());
        assert!(kdf
            .derive(&key, &vec![0u8; SALT_MAX + 1], b"", &mut [0u8; 8])
            .is_err());
    }
}
