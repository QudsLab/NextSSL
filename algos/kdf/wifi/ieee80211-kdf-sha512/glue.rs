//! Adapter: hostap `sha512_prf` (IEEE 802.11 KDF-Hash-Length with HMAC-SHA-512 (802.11r/w, SAE, OWE, DPP key derivation); verbatim C from wpa_supplicant/hostapd, symbols renamed `nextssl__ieee80211_kdf_sha512__*`)
//! -> nextssl `Kdf`. Glue only, no crypto logic. Key = the key K, salt = the data/context bytes, info = the label
//! (ASCII text without NUL bytes; hostap passes it as a C string). HMAC-SHA512(K, i (LE16) || label || context || Length in bits (LE16)); Length is 16 bits, so at most 8191 bytes.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const KEY_MAX: usize = 4096;
const SALT_MAX: usize = 65536;
const INFO_MAX: usize = 1024;
const OUT_MAX: usize = 8191;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_char, c_int};
    extern "C" {
        #[link_name = "nextssl__ieee80211_kdf_sha512__shim_derive"]
        pub fn derive(
            out: *mut u8,
            outlen: usize,
            key: *const u8,
            keylen: usize,
            label: *const c_char,
            data: *const u8,
            datalen: usize,
        ) -> c_int;
    }
}

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, KEY_MAX)),
            salt: Some(Len::range(0, SALT_MAX)),
            info: Some(Len::range(0, INFO_MAX)),
            out: Some(Len::range(1, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, KEY_MAX).check("key", ikm.len())?;
        Len::range(0, SALT_MAX).check("salt", salt.len())?;
        Len::range(0, INFO_MAX).check("info", info.len())?;
        Len::range(1, OUT_MAX).check("out", out.len())?;
        if info.contains(&0) {
            return Err(Error::InvalidInput(
                "info (the label) must not contain a NUL byte",
            ));
        }
        let mut label = zeroize::Zeroizing::new(Vec::with_capacity(info.len() + 1));
        label.extend_from_slice(info);
        label.push(0);
        // SAFETY: every pointer is a live slice passed with its length (checked above); label is NUL-terminated
        // with no interior NUL; out is writable for its length.
        let rc = unsafe {
            ffi::derive(
                out.as_mut_ptr(),
                out.len(),
                ikm.as_bytes().as_ptr(),
                ikm.len(),
                label.as_ptr().cast(),
                salt.as_ptr(),
                salt.len(),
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
                Len::range(1, KEY_MAX),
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
        let key = SymmetricKey::from_bytes(b"key", Len::range(1, KEY_MAX)).unwrap();
        let mut out = vec![0u8; OUT_MAX + 1];
        assert!(k.derive(&key, b"", b"label", &mut out).is_err());
        assert!(k.derive(&key, b"", b"la\0bel", &mut out[..16]).is_err());
    }
}
