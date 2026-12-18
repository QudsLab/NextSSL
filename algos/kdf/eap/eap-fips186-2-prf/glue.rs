//! Adapter: hostap `fips186_2_prf` (FIPS 186-2 change notice 1 PRF with the SHA-1 G function, as EAP-SIM (RFC 4186)
//! and EAP-AKA (RFC 4187) expand the master key; verbatim C from wpa_supplicant/hostapd, symbols renamed
//! `nextssl__eap_fips186_2_prf__*`) -> nextssl `Kdf`. Glue only, no crypto logic. Key = XKEY (exactly 20 bytes, b = 160),
//! no salt and no info, output a multiple of 40 bytes (hostap writes whole 40-byte blocks only).

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const KEY_LEN: usize = 20;
const OUT_MAX: usize = 40 * 1024;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__eap_fips186_2_prf__shim_derive"]
        pub fn derive(out: *mut u8, outlen: usize, key: *const u8, keylen: usize) -> c_int;
    }
}

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            salt: Some(Len::fixed(0)),
            info: Some(Len::fixed(0)),
            out: Some(Len::range(40, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", ikm.len())?;
        Len::fixed(0).check("salt", salt.len())?;
        Len::fixed(0).check("info", info.len())?;
        Len::range(40, OUT_MAX).check("out", out.len())?;
        if out.len() % 40 != 0 {
            return Err(Error::InvalidInput("out must be a multiple of 40 bytes"));
        }
        // SAFETY: out and the key are live slices passed with their lengths (checked above).
        let rc = unsafe {
            ffi::derive(
                out.as_mut_ptr(),
                out.len(),
                ikm.as_bytes().as_ptr(),
                ikm.len(),
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::InvalidInput("derivation refused for these lengths"));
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
                Len::fixed(KEY_LEN),
            )
            .unwrap();
            k.derive(&key, &[], &[], &mut got).unwrap();
            assert_eq!(got, want, "{}", v["id"]);
        }
    }

    #[test]
    fn refuses_bad_lengths() {
        let k = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[7u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        assert!(k.derive(&key, &[], &[], &mut [0u8; 41]).is_err());
        assert!(k.derive(&key, b"x", &[], &mut [0u8; 40]).is_err());
    }
}
