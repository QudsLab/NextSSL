//! Adapter: SNOW 3G (ETSI/SAGE reference code from mitshell/CryptoMobile C_alg/SNOW_3G.c, verbatim C, symbols renamed
//! `nextssl__snow_3g__*`) -> nextssl `StreamCipher`. Glue only, no crypto logic. Key 16 bytes, IV (nonce) 16 bytes, at most 2^28 bytes
//! of keystream per call. The upstream keeps its state in globals, so every call is serialised by a mutex. Unauthenticated: pair with a MAC.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};
use std::sync::Mutex;

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 16;
const MAX_LEN: usize = 1 << 28;

/// The reference code has file-scope state (LFSR, FSM): one call at a time.
static LOCK: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__snow_3g__shim_apply"]
        pub fn apply(
            key: *const u8,
            keylen: usize,
            iv: *const u8,
            ivlen: usize,
            data: *mut u8,
            len: usize,
        ) -> c_int;
    }
}

struct Cipher;

impl StreamCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        Len::range(0, MAX_LEN).check("data", data.len())?;
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: key and nonce are valid for exactly KEY_LEN / NONCE_LEN bytes (checked above) and only read; `data` is a valid
        // mutable slice processed in place; the callee keeps no pointer; the mutex serialises the upstream's global state.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::apply(
                key.as_bytes().as_ptr(),
                KEY_LEN,
                nonce.as_ptr(),
                NONCE_LEN,
                data.as_mut_ptr(),
                data.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("snow 3g failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Cipher))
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

    #[test]
    fn kat_file() {
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("kat.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        assert_eq!(doc["algorithm"], "snow-3g");
        let c = Cipher;
        let vs = doc["vectors"].as_array().unwrap();
        assert!(!vs.is_empty());
        for v in vs {
            let mut d = unhex(v["data_hex"].as_str().unwrap());
            c.apply_keystream(
                &key(&unhex(v["key_hex"].as_str().unwrap())),
                &unhex(v["nonce_hex"].as_str().unwrap()),
                &mut d,
            )
            .unwrap();
            assert_eq!(d, unhex(v["out_hex"].as_str().unwrap()), "{}", v["id"]);
        }
    }

    #[test]
    fn roundtrip_and_lengths() {
        let c = Cipher;
        let k = key(&[9u8; KEY_LEN]);
        let n = [5u8; NONCE_LEN];
        let mut d = *b"hello stream cipher";
        c.apply_keystream(&k, &n, &mut d).unwrap();
        assert_ne!(&d, b"hello stream cipher");
        c.apply_keystream(&k, &n, &mut d).unwrap();
        assert_eq!(&d, b"hello stream cipher");
        assert!(matches!(
            c.apply_keystream(&key(&[1u8; KEY_LEN - 1]), &n, &mut d),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            c.apply_keystream(&k, &n[..NONCE_LEN - 1], &mut d),
            Err(Error::InvalidLength { .. })
        ));
    }
}
