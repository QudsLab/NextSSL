//! Adapter: hostap ms_funcs.c (MS-CHAPv2 NT-Response (RFC 2759 GenerateNTResponse); verbatim C from wpa_supplicant/hostapd, symbols renamed `nextssl__ms_chapv2__*`)
//! -> nextssl `Kdf`. Glue only, no crypto logic. key = the password (UTF-8, at most 256 bytes: hostap converts it to UCS-2), salt = AuthenticatorChallenge (16) || PeerChallenge (16), info = the user name (at most 256 bytes, sent as given), out = the 24-byte NT-Response. A broken protocol (DES with a 56-bit effective key
//! search), kept for interoperability and archive use only.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

/// hostap's utf8_to_ucs2 output buffer holds 256 UCS-2 characters
const PW_MAX: usize = 256;
const SALT: usize = 32;
const INFO_MAX: usize = 256;
const OUT: usize = 24;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__ms_chapv2__shim_derive"]
        pub fn derive(
            challenges32: *const u8,
            user: *const u8,
            userlen: usize,
            pw: *const u8,
            pwlen: usize,
            out24: *mut u8,
        ) -> c_int;
    }
}

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, PW_MAX)),
            salt: Some(Len::fixed(SALT)),
            info: Some(Len::range(0, INFO_MAX)),
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, PW_MAX).check("key (password)", ikm.len())?;
        Len::fixed(SALT).check("salt (challenge)", salt.len())?;
        Len::range(0, INFO_MAX).check("info", info.len())?;
        Len::fixed(OUT).check("out", out.len())?;
        if core::str::from_utf8(ikm.as_bytes()).is_err() {
            return Err(Error::InvalidInput(
                "password must be UTF-8 (it is converted to UCS-2)",
            ));
        }
        // SAFETY: every pointer is a live slice passed with its length (checked above); out is 24 writable bytes;
        // the callee keeps no pointer.
        let rc = unsafe {
            ffi::derive(
                salt.as_ptr(),
                info.as_ptr(),
                info.len(),
                ikm.as_bytes().as_ptr(),
                ikm.len(),
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::InvalidInput(
                "password refused (UTF-8 to UCS-2 conversion failed)",
            ));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Impl))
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
        let k = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 4);
        for v in vectors {
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut got = vec![0u8; want.len()];
            let key = SymmetricKey::from_bytes(
                &unhex(v["key_hex"].as_str().unwrap()),
                Len::range(1, PW_MAX),
            )
            .unwrap();
            k.derive(
                &key,
                &unhex(v["salt_hex"].as_str().unwrap()),
                &unhex(v["info_hex"].as_str().unwrap()),
                &mut got,
            )
            .unwrap();
            assert_eq!(got, want, "{}", v["id"]);
        }
    }

    #[test]
    fn refuses_bad_input() {
        let k = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(b"pw", Len::range(1, PW_MAX)).unwrap();
        let mut out = [0u8; OUT];
        assert!(k.derive(&key, &[0u8; SALT + 1], b"", &mut out).is_err());
        assert!(k.derive(&key, &[0u8; SALT], b"", &mut out[..23]).is_err());
        let bad = SymmetricKey::from_bytes(&[0xff, 0xfe], Len::range(1, PW_MAX)).unwrap();
        assert!(k.derive(&bad, &[0u8; SALT], b"", &mut out).is_err());
    }
}
