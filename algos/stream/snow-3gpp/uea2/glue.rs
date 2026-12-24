//! Adapter: 3GPP UEA2 / 128-EEA1 confidentiality (SNOW 3G f8, ETSI/SAGE reference code from mitshell/CryptoMobile C_alg/SNOW_3G.c, verbatim C,
//! symbols renamed `nextssl__uea2__*`) -> nextssl `StreamCipher`. Glue only, no crypto logic.
//! Key 16 bytes (CK). Nonce 6 bytes: COUNT (u32, big-endian) || BEARER (0..=31) || DIRECTION (0 or 1); values outside
//! those ranges are refused (the reference would shift them silently). Whole bytes only (bit length = 8 * data length),
//! at most 2^24 bytes per call. The reference keeps its state in globals, so every call is serialised by a mutex.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};
use std::sync::Mutex;

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 6;
const MAX_LEN: usize = 1 << 24;

static LOCK: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_uint};
    extern "C" {
        #[link_name = "nextssl__uea2__shim_f8"]
        pub fn f8(
            key: *const u8,
            count: c_uint,
            bearer: c_uint,
            dir: c_uint,
            data: *mut u8,
            len: usize,
        ) -> c_int;
    }
}

struct F8;

impl StreamCipher for F8 {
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
        let count = u32::from_be_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        if nonce[4] > 31 {
            return Err(Error::InvalidInput("uea2: BEARER must be 0..=31"));
        }
        if nonce[5] > 1 {
            return Err(Error::InvalidInput("uea2: DIRECTION must be 0 or 1"));
        }
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: key is valid for 16 bytes (checked) and only read; data is a valid mutable slice of data.len() <= 2^24
        // bytes, processed through a padded copy; the callee keeps no pointer; the mutex serialises the global state.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::f8(
                key.as_bytes().as_ptr(),
                count,
                nonce[4].into(),
                nonce[5].into(),
                data.as_mut_ptr(),
                data.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("uea2: allocation failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(F8))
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
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 4);
        for v in vectors {
            let key = SymmetricKey::from_bytes(
                &unhex(v["key_hex"].as_str().unwrap()),
                Len::fixed(KEY_LEN),
            )
            .unwrap();
            let mut data = unhex(v["data_hex"].as_str().unwrap());
            c.apply_keystream(&key, &unhex(v["nonce_hex"].as_str().unwrap()), &mut data)
                .unwrap();
            assert_eq!(data, unhex(v["out_hex"].as_str().unwrap()), "{}", v["id"]);
        }
    }

    #[test]
    fn refuses_bad_input() {
        let c = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        assert!(c
            .apply_keystream(&key, &[0, 0, 0, 0, 32, 0], &mut [0u8; 8])
            .is_err());
        assert!(c
            .apply_keystream(&key, &[0, 0, 0, 0, 0, 2], &mut [0u8; 8])
            .is_err());
        assert!(c.apply_keystream(&key, &[0u8; 5], &mut [0u8; 8]).is_err());
    }
}
