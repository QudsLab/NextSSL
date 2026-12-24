//! Adapter: libtomcrypt CFB with a 1-bit feedback width (`cfb_start_ex(width = 1)`; verbatim C, symbols renamed
//! `nextssl__aes_cfb1__*`) over AES -> nextssl `BlockMode`. Glue only, no crypto logic. AES-CFB1 of NIST SP 800-38A
//! (s = 1): key 16, 24 or 32 bytes (AES-128/192/256), IV 16 bytes; data in whole bytes, bits taken MSB first.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};
use std::sync::Once;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulong};
    extern "C" {
        #[link_name = "nextssl__aes_cfb1__shim_init"]
        pub fn init() -> c_int;
        #[link_name = "nextssl__aes_cfb1__shim_crypt"]
        pub fn crypt(
            enc: c_int,
            key: *const u8,
            keylen: c_int,
            iv: *const u8,
            input: *const u8,
            out: *mut u8,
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

struct Mode;

impl Mode {
    #[allow(unsafe_code)]
    fn run(
        &self,
        enc: bool,
        key: &SymmetricKey,
        iv: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        let k = key.as_bytes();
        if ![16, 24, 32].contains(&k.len()) {
            return Err(Error::InvalidLength {
                what: "key (16, 24 or 32 bytes)",
                got: k.len(),
                min: 16,
                max: 32,
            });
        }
        Len::fixed(16).check("iv", iv.len())?;
        if data.is_empty() {
            return Ok(());
        }
        // the upstream counts bits in a 64-bit value: len * 8 must not overflow
        let len = core::ffi::c_ulong::try_from(data.len())
            .ok()
            .filter(|l| l.checked_mul(8).is_some())
            .ok_or(Error::InvalidInput("aes-cfb1: data too long"))?;
        ready()?;
        // SAFETY: key is 16/24/32 bytes, iv 16, data and out data.len() bytes (checked above); the callee reads and
        // writes only those and keeps no pointer.
        let rc = unsafe {
            ffi::crypt(
                i32::from(enc),
                k.as_ptr(),
                k.len() as i32,
                iv.as_ptr(),
                data.as_ptr(),
                out.as_mut_ptr(),
                len,
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("aes-cfb1: libtomcrypt refused"));
        }
        Ok(())
    }
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(16, 32)),
            nonce: Some(Len::fixed(16)),
            block: Some(Len::fixed(16)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; pt.len()];
        self.run(true, key, nonce, pt, &mut out)?;
        Ok(out)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(vec![0u8; ct.len()]);
        self.run(false, key, nonce, ct, &mut out)?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode))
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
        assert!(vectors.len() >= 6);
        for v in vectors {
            let kb = unhex(v["key_hex"].as_str().unwrap());
            let key = SymmetricKey::from_bytes(&kb, Len::fixed(kb.len())).unwrap();
            let (iv, pt, ct) = (
                unhex(v["nonce_hex"].as_str().unwrap()),
                unhex(v["pt_hex"].as_str().unwrap()),
                unhex(v["ct_hex"].as_str().unwrap()),
            );
            assert_eq!(m.encrypt(&key, &iv, &pt).unwrap(), ct, "{}", v["id"]);
            assert_eq!(
                &m.decrypt(&key, &iv, &ct).unwrap()[..],
                &pt[..],
                "{}",
                v["id"]
            );
        }
    }

    #[test]
    fn refuses_bad_input() {
        let m = new(&Params::new()).unwrap();
        let k20 = SymmetricKey::from_bytes(&[1u8; 20], Len::fixed(20)).unwrap();
        assert!(m.encrypt(&k20, &[0; 16], &[0; 4]).is_err());
        let k16 = SymmetricKey::from_bytes(&[1u8; 16], Len::fixed(16)).unwrap();
        assert!(m.encrypt(&k16, &[0; 15], &[0; 4]).is_err());
    }
}
