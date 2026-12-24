//! Adapter: libtomcrypt f8 mode (`f8_start`/`f8_encrypt`; verbatim C, symbols renamed `nextssl__srtp_aes_f8__*`)
//! over AES-128 -> nextssl `StreamCipher`. Glue only, no crypto logic. AES-f8 of RFC 3711 4.1.2 (SRTP): key = the
//! 16-byte session encryption key || the session salt (1..=16 bytes; SRTP uses 14), nonce = the 16-byte IV
//! (RFC 3711 4.1.2.2/4.1.2.3). Encryption and decryption are the same keystream XOR.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};
use std::sync::Once;

const AES_KEY: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulong};
    extern "C" {
        #[link_name = "nextssl__srtp_aes_f8__shim_init"]
        pub fn init() -> c_int;
        #[link_name = "nextssl__srtp_aes_f8__shim_apply"]
        pub fn apply(
            key: *const u8,
            keylen: c_int,
            salt: *const u8,
            saltlen: c_int,
            iv: *const u8,
            data: *mut u8,
            len: c_ulong,
        ) -> c_int;
    }
}

static INIT: Once = Once::new();
static mut INIT_OK: bool = false;

#[allow(unsafe_code)]
fn ready() -> Result<()> {
    // SAFETY: shim_init only registers the AES descriptor; Once runs it exactly once and INIT_OK is written only
    // inside call_once, before any read (Once gives the happens-before edge).
    INIT.call_once(|| unsafe { INIT_OK = ffi::init() == 0 });
    #[allow(static_mut_refs)]
    // SAFETY: read after call_once completed (see above).
    if unsafe { INIT_OK } {
        Ok(())
    } else {
        Err(Error::Backend("AES descriptor registration failed"))
    }
}

struct F8;

impl StreamCipher for F8 {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(AES_KEY + 1, 2 * AES_KEY)),
            nonce: Some(Len::fixed(16)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        Len::range(AES_KEY + 1, 2 * AES_KEY)
            .check("key (16-byte AES key || 1..=16-byte salt)", key.len())?;
        Len::fixed(16).check("nonce (f8 IV)", nonce.len())?;
        if data.is_empty() {
            return Ok(());
        }
        let len = core::ffi::c_ulong::try_from(data.len())
            .map_err(|_| Error::InvalidInput("srtp-aes-f8: data too long"))?;
        ready()?;
        let (k, salt) = key.as_bytes().split_at(AES_KEY);
        // SAFETY: k is 16 bytes, salt 1..=16, nonce 16, data data.len() bytes (checked above); the callee reads and
        // writes only those (in place) and keeps no pointer. On failure data is unchanged: f8_start fails before
        // any output.
        let rc = unsafe {
            ffi::apply(
                k.as_ptr(),
                AES_KEY as i32,
                salt.as_ptr(),
                salt.len() as i32,
                nonce.as_ptr(),
                data.as_mut_ptr(),
                len,
            )
        };
        if rc != 0 {
            return Err(Error::Backend("srtp-aes-f8: libtomcrypt refused"));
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
            let kb = unhex(v["key_hex"].as_str().unwrap());
            let key = SymmetricKey::from_bytes(&kb, Len::fixed(kb.len())).unwrap();
            let (iv, pt, ct) = (
                unhex(v["nonce_hex"].as_str().unwrap()),
                unhex(v["pt_hex"].as_str().unwrap()),
                unhex(v["ct_hex"].as_str().unwrap()),
            );
            let mut d = pt.clone();
            c.apply_keystream(&key, &iv, &mut d).unwrap();
            assert_eq!(d, ct, "{}", v["id"]);
            c.apply_keystream(&key, &iv, &mut d).unwrap();
            assert_eq!(d, pt, "{}", v["id"]);
        }
    }

    #[test]
    fn refuses_bad_input() {
        let c = new(&Params::new()).unwrap();
        let mut d = [0u8; 8];
        let k16 = SymmetricKey::from_bytes(&[1u8; 16], Len::fixed(16)).unwrap();
        assert!(c.apply_keystream(&k16, &[0; 16], &mut d).is_err());
        let k33 = SymmetricKey::from_bytes(&[1u8; 33], Len::fixed(33)).unwrap();
        assert!(c.apply_keystream(&k33, &[0; 16], &mut d).is_err());
        let k30 = SymmetricKey::from_bytes(&[1u8; 30], Len::fixed(30)).unwrap();
        assert!(c.apply_keystream(&k30, &[0; 12], &mut d).is_err());
        assert_eq!(d, [0u8; 8]);
    }
}
