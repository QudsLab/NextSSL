//! Adapter: vmac-128-aes = VMAC with AES-128 and a 16-byte tag (draft-krovetz-vmac-01), Crypto++ `VMAC<AES, 128>` (verbatim
//! C++, namespace renamed `nextssl_vmac_128_aes_CryptoPP`, portable build without asm) -> nextssl `Mac`. Wiring only.
//! Key 16 bytes. Message layout: data = 8-byte nonce || message (the Mac trait has no nonce argument; 8 bytes is the
//! nonce length of every published vector). Never use one nonce twice under one key.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 8;
const TAG_LEN: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__vmac_128_aes__tag"]
        pub fn tag(
            key: *const u8,
            nonce: *const u8,
            m: *const u8,
            len: usize,
            tag: *mut u8,
        ) -> c_int;
    }
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            block: Some(Len::fixed(NONCE_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        let k = key.as_bytes();
        Len::fixed(KEY_LEN).check("key", k.len())?;
        Len::range(NONCE_LEN, usize::MAX).check("data (8-byte nonce || message)", data.len())?;
        let (n, m) = data.split_at(NONCE_LEN);
        // SAFETY: k is 16 bytes, n 8 bytes, out TAG_LEN bytes (all checked above) and m is m.len() bytes; the callee
        // reads and writes only those and keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::tag(
                k.as_ptr(),
                n.as_ptr(),
                m.as_ptr(),
                m.len(),
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("vmac failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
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
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    fn load(name: &str) -> serde_json::Value {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn kat_short() {
        let m = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in load("kat.json")["vectors"].as_array().unwrap() {
            let mut out = [0u8; TAG_LEN];
            m.tag(
                &key(&unhex(v["key_hex"].as_str().unwrap())),
                &unhex(v["msg_hex"].as_str().unwrap()),
                &mut out,
            )
            .unwrap();
            assert_eq!(
                out.to_vec(),
                unhex(v["tag_hex"].as_str().unwrap()),
                "{}",
                v["id"]
            );
            n += 1;
        }
        assert!(n >= 9, "too few vectors ran: {n}");
    }

    /// Long messages (`pattern` repeated `repeat` times, then `tail`) and published NotVerify tags.
    #[test]
    fn kat_extra() {
        let m = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in load("vmac-extra.json")["vectors"].as_array().unwrap() {
            let mut data = unhex(v["nonce_hex"].as_str().unwrap());
            let pat = unhex(v["pattern_hex"].as_str().unwrap());
            for _ in 0..v["repeat"].as_u64().unwrap() {
                data.extend_from_slice(&pat);
            }
            data.extend(unhex(v["tail_hex"].as_str().unwrap()));
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let want = unhex(v["tag_hex"].as_str().unwrap());
            let mut out = [0u8; TAG_LEN];
            m.tag(&k, &data, &mut out).unwrap();
            if v["verify"].as_bool().unwrap() {
                assert_eq!(out.to_vec(), want, "{}", v["id"]);
            } else {
                assert_ne!(out.to_vec(), want, "{}", v["id"]);
                assert!(!m.verify(&k, &data, &want).unwrap(), "{}", v["id"]);
            }
            n += 1;
        }
        assert!(n >= 2, "too few vectors ran: {n}");
    }

    #[test]
    fn lengths() {
        let m = new(&Params::new()).unwrap();
        let k = key(&[7u8; KEY_LEN]);
        let mut out = [0u8; TAG_LEN];
        assert!(m.tag(&k, &[0u8; NONCE_LEN - 1], &mut out).is_err());
        assert!(m
            .tag(&k, &[0u8; NONCE_LEN], &mut [0u8; TAG_LEN + 1])
            .is_err());
        assert!(m
            .tag(&key(&[7u8; KEY_LEN + 8]), &[0u8; NONCE_LEN], &mut out)
            .is_err());
        m.tag(&k, &[0u8; NONCE_LEN], &mut out).unwrap();
    }
}
