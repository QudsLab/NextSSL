//! Adapter: MySQL 3.23 OLD_PASSWORD hash (pre-4.1 `mysql323`), MariaDB sql/password.c `hash_password` (verbatim C,
//! symbols renamed `nextssl__mysql323__*`) -> nextssl `Hash`. Glue only, no crypto logic. Output: the two 31-bit words
//! big-endian (8 bytes; their hex is the 16-digit string MySQL stores). As upstream, spaces and tabs in the password are
//! skipped. Input at most 4096 bytes. Broken (a 62-bit non-cryptographic hash, unsalted); only reachable through the
//! root API.

use nextssl_core::{Error, Hash, Params, Result};

const OUT_LEN: usize = 8;
const PW_MAX: usize = 4096;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__mysql323__shim_digest"]
        pub fn digest(pw: *const u8, pwlen: usize, out8: *mut u8) -> c_int;
    }
}

struct Mysql323;

impl Hash for Mysql323 {
    fn output_len(&self) -> usize {
        OUT_LEN
    }

    #[allow(unsafe_code)]
    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != OUT_LEN {
            return Err(Error::BadOutputLen {
                expected: OUT_LEN,
                got: out.len(),
            });
        }
        if data.len() > PW_MAX {
            return Err(Error::InvalidLength {
                what: "password",
                got: data.len(),
                min: 0,
                max: PW_MAX,
            });
        }
        // SAFETY: data is valid for data.len() <= 4096 bytes, out for exactly 8 bytes (checked); no pointer is kept.
        let rc = unsafe { ffi::digest(data.as_ptr(), data.len(), out.as_mut_ptr()) };
        if rc != 0 {
            out.fill(0);
            return Err(Error::InvalidInput("password refused"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(Mysql323))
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
        let h = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 4);
        for v in vectors {
            let mut out = [0u8; OUT_LEN];
            h.digest(&unhex(v["msg_hex"].as_str().unwrap()), &mut out)
                .unwrap();
            assert_eq!(
                out.to_vec(),
                unhex(v["out_hex"].as_str().unwrap()),
                "{}",
                v["id"]
            );
        }
    }

    #[test]
    fn refuses_bad_input() {
        let h = new(&Params::new()).unwrap();
        assert!(h.digest(b"pw", &mut [0u8; OUT_LEN - 1]).is_err());
        assert!(h.digest(&[b'a'; PW_MAX + 1], &mut [0u8; OUT_LEN]).is_err());
    }
}
