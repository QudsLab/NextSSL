//! Adapter: RustCrypto-style crate `aegis` (pure-rust backend), AEGISMAC-128L -> nextssl `Mac`.
//! Key exactly 16 bytes. The MAC nonce is the optional parameter `nonce` (16 bytes, default zero).
//! Tag length is the parameter `tag_len` (16 or 32 bytes, default 16); any other length is an error.

use aegis::aegis128l::Aegis128LMac;
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey, Zeroize, Zeroizing};

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 16;

struct Impl {
    tag_len: usize,
    nonce: Zeroizing<[u8; NONCE_LEN]>,
}

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            tag: Some(Len::fixed(self.tag_len)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(self.tag_len).check("tag", out.len())?;
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        k.copy_from_slice(key.as_bytes());
        if self.tag_len == 16 {
            let mut st = Aegis128LMac::<16>::new_with_nonce(&k, &self.nonce);
            st.update(data);
            let mut t = st.finalize();
            out.copy_from_slice(&t);
            t.zeroize();
        } else {
            let mut st = Aegis128LMac::<32>::new_with_nonce(&k, &self.nonce);
            st.update(data);
            let mut t = st.finalize();
            out.copy_from_slice(&t);
            t.zeroize();
        }
        Ok(())
    }
}

/// Registry constructor. Optional parameters `tag_len` (16 | 32, default 16) and `nonce` (16 bytes).
pub fn new(params: &Params) -> Result<Box<dyn Mac>> {
    let n = params.opt_u64("tag_len")?.unwrap_or(16);
    if n != 16 && n != 32 {
        return Err(Error::ParamOutOfRange("tag_len"));
    }
    let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
    if let Some(b) = params.opt_bytes("nonce")? {
        Len::fixed(NONCE_LEN).check("nonce", b.len())?;
        nonce.copy_from_slice(b);
    }
    Ok(Box::new(Impl {
        tag_len: n as usize,
        nonce,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Value;
    use serde_json::Value as J;
    use std::path::PathBuf;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex length");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn load(name: &str) -> J {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    fn key(bytes: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(bytes, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn known_answers() {
        let doc = load("draft-aegismac.json");
        assert_eq!(doc["algorithm"], "aegis128l-mac");
        let mut total = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let want = unhex(v["tag_hex"].as_str().unwrap());
            let p = Params::new()
                .with("tag_len", Value::U64(want.len() as u64))
                .with(
                    "nonce",
                    Value::Bytes(unhex(v["nonce_hex"].as_str().unwrap())),
                );
            let m = new(&p).unwrap();
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let data = unhex(v["data_hex"].as_str().unwrap());
            let mut got = vec![0u8; want.len()];
            m.tag(&k, &data, &mut got).unwrap();
            assert_eq!(got, want, "{id}");
            assert!(m.verify(&k, &data, &want).unwrap(), "{id}");
            let mut bad = want.clone();
            bad[0] ^= 0x80;
            assert!(!m.verify(&k, &data, &bad).unwrap(), "{id} bitflip");
            total += 1;
        }
        assert!(total >= 2, "too few vectors ran: {total}");
    }

    #[test]
    fn rejects_bad_lengths_and_params() {
        let m = new(&Params::new()).unwrap();
        let k = key(&[1u8; 16]);
        assert!(m.tag(&k, b"x", &mut [0u8; 15]).is_err());
        assert!(m.tag(&k, b"x", &mut [0u8; 32]).is_err());
        assert!(m.tag(&key(&[1u8; 15]), b"x", &mut [0u8; 16]).is_err());
        assert!(new(&Params::new().with("tag_len", Value::U64(24))).is_err());
        assert!(new(&Params::new().with("nonce", Value::Bytes(vec![0; 15]))).is_err());
    }
}
