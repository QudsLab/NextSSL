//! Adapter: libtomcrypt XCBC-MAC over AES-128 (verbatim C, symbols renamed `nextssl__prf_aes128_xcbc__*`) -> nextssl `Mac`.
//! RFC 4434 AES-XCBC-PRF-128: any key length (RFC 4434 section 2 key rule in shim.c), 16-byte output.
//! Glue only, no crypto logic; AES comes from the upstream cipher descriptor registry (registered once under `std::sync::Once`).
//! Generated wiring, UNTESTED (not yet compiled).

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};
use std::sync::Once;

const TAG_LEN: usize = 16;
const KEY_MIN: usize = 0;
const KEY_MAX: usize = 65536;
const MSG_MAX: usize = 1 << 30;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulong};
    extern "C" {
        #[link_name = "nextssl__prf_aes128_xcbc__shim_init"]
        pub fn init() -> c_int;
        #[link_name = "nextssl__prf_aes128_xcbc__shim_tag"]
        pub fn tag(
            key: *const u8,
            data: *const u8,
            len: c_ulong,
            out: *mut u8,
            taglen: c_ulong,
        ) -> c_int;
        #[link_name = "nextssl__prf_aes128_xcbc__shim_prf"]
        pub fn prf(
            key: *const u8,
            keylen: c_ulong,
            data: *const u8,
            len: c_ulong,
            out: *mut u8,
        ) -> c_int;
    }
}

static INIT: Once = Once::new();

fn ensure_init() -> Result<()> {
    let mut rc = 0;
    // SAFETY: shim_init takes no arguments and only registers the AES descriptor in upstream tables; run once.
    #[allow(unsafe_code)]
    INIT.call_once(|| rc = unsafe { ffi::init() });
    if rc != 0 {
        return Err(Error::Backend("cipher registration failed"));
    }
    Ok(())
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY_MIN, KEY_MAX)),
            tag: Some(Len::fixed(TAG_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(KEY_MIN, KEY_MAX).check("key", key.len())?;
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        Len::range(0, MSG_MAX).check("data", data.len())?;
        ensure_init()?;
        // SAFETY: key valid for key.len() bytes (checked; the tag variant reads exactly 16), data for data.len(),
        // out for exactly TAG_LEN bytes (checked); the callee keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            if true {
                ffi::prf(
                    key.as_bytes().as_ptr(),
                    key.len() as core::ffi::c_ulong,
                    data.as_ptr(),
                    data.len() as core::ffi::c_ulong,
                    out.as_mut_ptr(),
                )
            } else {
                ffi::tag(
                    key.as_bytes().as_ptr(),
                    data.as_ptr(),
                    data.len() as core::ffi::c_ulong,
                    out.as_mut_ptr(),
                    TAG_LEN as core::ffi::c_ulong,
                )
            }
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("xcbc failed"));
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
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn known_answers() {
        let m = new(&Params::new()).unwrap();
        for (k, msg, t) in [
            (
                "000102030405060708090a0b0c0d0e0f",
                "",
                "75f0251d528ac01c4573dfd584d79f29",
            ),
            (
                "000102030405060708090a0b0c0d0e0f",
                "000102",
                "5b376580ae2f19afe7219ceef172756f",
            ),
            (
                "000102030405060708090a0b0c0d0e0f",
                "000102030405060708090a0b0c0d0e0f",
                "d2a246fa349b68a79998a4394ff7a263",
            ),
            (
                "000102030405060708090a0b0c0d0e0f",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "f54f0ec8d2b9f3d36807734bd5283fd4",
            ),
            (
                "000102030405060708090a0b0c0d0e0f",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021",
                "becbb3bccdb518a30677d5481fb6b4d8",
            ),
        ] {
            let mut out = [0u8; TAG_LEN];
            m.tag(&key(&unhex(k)), &unhex(msg), &mut out).unwrap();
            assert_eq!(out.to_vec(), unhex(t));
            assert!(m.verify(&key(&unhex(k)), &unhex(msg), &unhex(t)).unwrap());
        }
    }

    #[test]
    fn lengths() {
        let m = new(&Params::new()).unwrap();
        let mut a = [0u8; TAG_LEN];
        assert!(matches!(
            m.tag(&key(&[7u8; 16]), b"x", &mut [0u8; TAG_LEN + 1]),
            Err(Error::InvalidLength { .. })
        ));
        if KEY_MAX == 16 {
            assert!(matches!(
                m.tag(&key(&[7u8; 15]), b"x", &mut a),
                Err(Error::InvalidLength { .. })
            ));
        }
    }
}
