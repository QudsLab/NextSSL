//! Adapter: ACPKM key meshing for Magma (R 1323565.1.017-2018, RFC 8645 6.1), gost-engine gost89.c
//! `acpkm_magma_key_meshing` (verbatim C, symbols renamed `nextssl__acpkm_magma__*`) -> nextssl `Kdf`. Glue only, no
//! crypto logic. Key = the 32-byte Magma key K1 (TC26 Z substitution block); no salt, no info; out = K2 || K3 || ...
//! (each K_{i+1} = Magma-ECB(K_i, D1..D4) with the fixed D = 0x80..0x9F; a prefix when the length is not a multiple
//! of 32), at most 1024 keys.

use nextssl_core::{Kdf, Len, Params, Result, Sizes, SymmetricKey};

const KEY_LEN: usize = 32;
const OUT_MAX: usize = 32 * 1024;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__acpkm_magma__shim_mesh"]
        pub fn mesh(key: *const u8, out: *mut u8, outlen: usize) -> c_int;
    }
}

struct Acpkm;

impl Kdf for Acpkm {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            salt: Some(Len::fixed(0)),
            info: Some(Len::fixed(0)),
            out: Some(Len::range(1, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", ikm.len())?;
        Len::fixed(0).check("salt", salt.len())?;
        Len::fixed(0).check("info", info.len())?;
        Len::range(1, OUT_MAX).check("out", out.len())?;
        // SAFETY: key is exactly 32 bytes, out is writable for out.len() bytes (all the callee writes); no pointer
        // is kept.
        let rc = unsafe { ffi::mesh(ikm.as_bytes().as_ptr(), out.as_mut_ptr(), out.len()) };
        debug_assert_eq!(rc, 0);
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Acpkm))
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
        for v in doc["vectors"].as_array().unwrap() {
            let key = SymmetricKey::from_bytes(
                &unhex(v["key_hex"].as_str().unwrap()),
                Len::fixed(KEY_LEN),
            )
            .unwrap();
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut got = vec![0u8; want.len()];
            k.derive(&key, &[], &[], &mut got).unwrap();
            assert_eq!(got, want, "{}", v["id"]);
            // a longer output starts with the same keys
            let mut longer = vec![0u8; want.len() + 40];
            k.derive(&key, &[], &[], &mut longer).unwrap();
            assert_eq!(&longer[..want.len()], &want[..]);
        }
    }

    #[test]
    fn refuses_bad_input() {
        let k = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[7u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        assert!(k.derive(&key, b"x", &[], &mut [0u8; 32]).is_err());
        assert!(k.derive(&key, &[], &[], &mut []).is_err());
        assert!(k
            .derive(&key, &[], &[], &mut vec![0u8; OUT_MAX + 1])
            .is_err());
    }
}
