//! Adapter: Linux kernel `crypto/michael_mic.c` (Michael MIC, TKIP; C, byte-identical, GPL-2.0-only,
//! symbol renamed `nextssl__michael_mic__*`) -> nextssl `Mac`. Key exactly 8 bytes, tag exactly 8 bytes.
//! Michael is weak by design (about 20 bits of security); tier `broken`, root API only.

use core::ffi::{c_int, c_uchar};
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY_LEN: usize = 8;
const TAG_LEN: usize = 8;

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__michael_mic__michael_tag"]
        fn michael_tag(
            key: *const c_uchar,
            data: *const c_uchar,
            len: usize,
            out: *mut c_uchar,
        ) -> c_int;
    }

    /// Precondition (checked by callers in this crate): `key.len() == KEY_LEN`, `out.len() == TAG_LEN`.
    #[allow(unsafe_code)]
    pub(super) fn run(key: &[u8], data: &[u8], out: &mut [u8]) -> bool {
        // SAFETY: `key` has exactly KEY_LEN readable bytes and `out` exactly TAG_LEN writable bytes
        // (precondition); `data` is a valid slice read for `data.len()` bytes. The callee keeps no
        // pointer. Zero-length slices give non-null aligned pointers.
        let rc = unsafe { michael_tag(key.as_ptr(), data.as_ptr(), data.len(), out.as_mut_ptr()) };
        rc == 0
    }
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        if ffi::run(key.as_bytes(), data, out) {
            Ok(())
        } else {
            Err(Error::Backend("michael-mic failed"))
        }
    }
}

/// Registry constructor. Michael MIC takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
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
        let doc = load("michael-testmgr.json");
        assert_eq!(doc["algorithm"], "michael-mic");
        let m = new(&Params::new()).unwrap();
        let mut total = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let data = unhex(v["data_hex"].as_str().unwrap());
            let want = unhex(v["tag_hex"].as_str().unwrap());
            let mut got = vec![0u8; TAG_LEN];
            m.tag(&k, &data, &mut got).unwrap();
            assert_eq!(got, want, "{id}");
            assert!(m.verify(&k, &data, &want).unwrap(), "{id}");
            let mut bad = want.clone();
            bad[0] ^= 0x80;
            assert!(!m.verify(&k, &data, &bad).unwrap(), "{id} bitflip");
            total += 1;
        }
        assert!(total >= 6, "too few vectors ran: {total}");
    }

    #[test]
    fn rejects_bad_lengths() {
        let m = new(&Params::new()).unwrap();
        let k = key(&[1u8; KEY_LEN]);
        assert!(m.tag(&k, b"x", &mut [0u8; TAG_LEN - 1]).is_err());
        assert!(m.tag(&k, b"x", &mut [0u8; TAG_LEN + 1]).is_err());
        assert!(m
            .tag(&key(&[1u8; KEY_LEN - 1]), b"x", &mut [0u8; TAG_LEN])
            .is_err());
        assert!(m.verify(&k, b"x", &[0u8; TAG_LEN - 1]).is_err());
    }
}
