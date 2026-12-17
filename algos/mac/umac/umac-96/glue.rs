//! Adapter: umac-96 = UMAC with a 12-byte tag (RFC 4418), Ted Krovetz's reference code as shipped in OpenSSH portable
//! (`umac.c` built with UMAC_OUTPUT_LEN=12, verbatim) with OpenSSH's public-domain `rijndael.c` as AES; symbols renamed `nextssl__umac_96__*`.
//! Wiring only. Key 16 bytes. Message layout: data = 8-byte nonce || message (the Mac trait has no nonce argument).
//! Never use one nonce twice under one key. Messages longer than 2^24 bytes are refused (`Error::InvalidInput`):
//! the upstream file says it "does not work properly on messages larger than 16MB" (the RFC's first 'a' * 2^25
//! vectors were wrong for that reason, see the 2006 errata). rijndael.c is table-based AES: not constant time.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 8;
const TAG_LEN: usize = 12;
/// Longest message the upstream handles correctly (2^24 bytes).
const MAX_MSG: usize = 1 << 24;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__umac_96__ns_tag"]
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
        Len::range(NONCE_LEN, NONCE_LEN + MAX_MSG).check(
            "data (8-byte nonce || message, message <= 2^24 bytes)",
            data.len(),
        )?;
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
            return Err(Error::Backend("umac: context allocation failed"));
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
        assert!(n >= 5, "too few vectors ran: {n}");
    }

    /// Long messages: `pattern` repeated and cut to `len` bytes (as nettle's test builds them).
    #[test]
    fn kat_long() {
        let m = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in load("umac-long.json")["vectors"].as_array().unwrap() {
            let pat = unhex(v["pattern_hex"].as_str().unwrap());
            let len = v["len"].as_u64().unwrap() as usize;
            let mut data = unhex(v["nonce_hex"].as_str().unwrap());
            data.extend(pat.iter().cycle().take(len));
            let mut out = [0u8; TAG_LEN];
            m.tag(
                &key(&unhex(v["key_hex"].as_str().unwrap())),
                &data,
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
            .tag(&key(&[7u8; KEY_LEN + 1]), &[0u8; NONCE_LEN], &mut out)
            .is_err());
        assert!(m
            .tag(&k, &vec![0u8; NONCE_LEN + MAX_MSG + 1], &mut out)
            .is_err());
        m.tag(&k, &[0u8; NONCE_LEN], &mut out).unwrap();
    }
}
