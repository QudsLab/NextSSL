//! Adapter: 3GPP 128-EIA1 integrity (SNOW 3G f9, ETSI/SAGE reference code from mitshell/CryptoMobile C_alg/SNOW_3G.c, verbatim C,
//! symbols renamed `nextssl__128_eia1__*`) -> nextssl `Mac`. Glue only, no crypto logic.
//! Key 16 bytes (IK), tag 4 bytes (MAC-I as 3GPP writes it). Data = COUNT (u32, big-endian) || BEARER || DIRECTION || message; BEARER must be 0..=31 and DIRECTION 0 or 1 (FRESH = BEARER << 27).
//! Whole bytes only (bit length = 8 * message length), message at most 2^24 bytes. The reference keeps its state in
//! globals, so every call is serialised by a mutex.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};
use std::sync::Mutex;

const KEY_LEN: usize = 16;
const HDR_LEN: usize = 6;
const TAG_LEN: usize = 4;
const MAX_MSG: usize = 1 << 24;

static LOCK: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_uint};
    extern "C" {
        #[link_name = "nextssl__128_eia1__shim_f9"]
        pub fn f9(
            key: *const u8,
            count: c_uint,
            fresh: c_uint,
            dir: c_uint,
            msg: *const u8,
            len: usize,
            out4: *mut u8,
        ) -> c_int;
    }
}

struct F9;

impl Mac for F9 {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            block: Some(Len::fixed(HDR_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        Len::range(HDR_LEN, HDR_LEN + MAX_MSG).check("data", data.len())?;
        let count = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if data[4] > 31 {
            return Err(Error::InvalidInput("128-eia1: BEARER must be 0..=31"));
        }
        // TS 33.401 B.2.2: 128-EIA1 is UIA2 with FRESH = BEARER || 0^27
        let fresh = u32::from(data[4]) << 27;
        let dir = data[5];
        if dir > 1 {
            return Err(Error::InvalidInput("128-eia1: DIRECTION must be 0 or 1"));
        }
        let msg = &data[HDR_LEN..];
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: key is valid for 16 bytes and msg for msg.len() <= 2^24 bytes (checked), both only read (through a
        // padded copy); out is exactly 4 writable bytes; no pointer is kept; the mutex serialises the global state.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::f9(
                key.as_bytes().as_ptr(),
                count,
                fresh,
                dir.into(),
                msg.as_ptr(),
                msg.len(),
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("128-eia1: allocation failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(F9))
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
        assert!(vectors.len() >= 2);
        for v in vectors {
            let key = SymmetricKey::from_bytes(
                &unhex(v["key_hex"].as_str().unwrap()),
                Len::fixed(KEY_LEN),
            )
            .unwrap();
            let mut tag = [0u8; TAG_LEN];
            m.tag(&key, &unhex(v["msg_hex"].as_str().unwrap()), &mut tag)
                .unwrap();
            assert_eq!(
                tag.to_vec(),
                unhex(v["tag_hex"].as_str().unwrap()),
                "{}",
                v["id"]
            );
        }
    }

    #[test]
    fn refuses_bad_input() {
        let m = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        let mut bad = vec![0u8; HDR_LEN + 4];
        bad[HDR_LEN - 1] = 2;
        assert!(m.tag(&key, &bad, &mut [0u8; TAG_LEN]).is_err());
        assert!(m
            .tag(&key, &[0u8; HDR_LEN - 1], &mut [0u8; TAG_LEN])
            .is_err());
        assert!(m.tag(&key, &[0u8; HDR_LEN], &mut [0u8; 3]).is_err());
    }
}
