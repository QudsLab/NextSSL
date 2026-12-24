//! Adapter: NT hash (NTOWFv1 = MD4 of the UTF-16LE password; RFC 2759 8.3 NtPasswordHash), hostap ms_funcs.c
//! `nt_password_hash` (verbatim C, symbols renamed `nextssl__nt_hash__*`) -> nextssl `Hash`. Glue only, no crypto
//! logic. The input is the password as UTF-8, at most 256 bytes (hostap converts it to at most 256 UCS-2 characters);
//! anything else is refused, never truncated. Broken (MD4, unsalted); only reachable through the root API.

use nextssl_core::{Error, Hash, Params, Result};

const OUT_LEN: usize = 16;
const PW_MAX: usize = 256;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__nt_hash__shim_digest"]
        pub fn digest(pw: *const u8, pwlen: usize, out16: *mut u8) -> c_int;
    }
}

struct NtHash;

impl Hash for NtHash {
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
        if core::str::from_utf8(data).is_err() {
            return Err(Error::InvalidInput(
                "NT hash password must be UTF-8 (it is converted to UCS-2)",
            ));
        }
        // SAFETY: data is valid for data.len() <= 256 bytes, out for exactly 16 bytes (checked); no pointer is kept.
        let rc = unsafe { ffi::digest(data.as_ptr(), data.len(), out.as_mut_ptr()) };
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
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(NtHash))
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
        assert!(h.digest(b"pw", &mut [0u8; 15]).is_err());
        assert!(h.digest(&[b'a'; PW_MAX + 1], &mut [0u8; OUT_LEN]).is_err());
        assert!(h.digest(&[0xff, 0xfe], &mut [0u8; OUT_LEN]).is_err());
    }
}
