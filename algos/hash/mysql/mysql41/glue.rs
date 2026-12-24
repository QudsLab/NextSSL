//! Adapter: MySQL 4.1+ PASSWORD() hash (`mysql41`, the mysql_native_password stored value), MariaDB sql/password.c
//! `my_make_scrambled_password` (verbatim C, symbols renamed `nextssl__mysql41__*`) -> nextssl `Hash`. Output:
//! hash_stage2 = SHA1(SHA1(password)) (20 bytes; MySQL stores '*' + its upper-case hex). The SHA-1 the C calls
//! (my_sha1) is RustCrypto sha1 through `nextssl__mysql41__sha1` below. Input at most 4096 bytes. Broken (unsalted
//! double SHA-1); only reachable through the root API.

use nextssl_core::{Error, Hash, Params, Result};

const OUT_LEN: usize = 20;
const PW_MAX: usize = 4096;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__mysql41__shim_digest"]
        pub fn digest(pw: *const u8, pwlen: usize, out20: *mut u8) -> c_int;
    }
}

/// my_sha1() for the verbatim C (compat/sha1_cb.c): SHA-1 of `buf[..len]` into `digest20[..20]`.
///
/// # Safety
/// `buf` must be valid for reads of `len` bytes (or `len == 0`) and `digest20` valid for writes of 20 bytes. It is
/// called only from compat/sha1_cb.c, with a password or a buffer that file owns, and password.c's
/// `uint8[MY_SHA1_HASH_SIZE]` arrays; no pointer is kept.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn nextssl__mysql41__sha1(buf: *const u8, len: usize, digest20: *mut u8) {
    use sha1::Digest;
    // SAFETY: the caller contract above (valid `buf` for `len` bytes, `digest20` for 20 bytes).
    let (input, out) = unsafe {
        (
            if len == 0 {
                &[][..]
            } else {
                core::slice::from_raw_parts(buf, len)
            },
            core::slice::from_raw_parts_mut(digest20, 20),
        )
    };
    out.copy_from_slice(&sha1::Sha1::digest(input));
}

struct Mysql41;

impl Hash for Mysql41 {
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
        // SAFETY: data is valid for data.len() <= 4096 bytes, out for exactly 20 bytes (checked); no pointer is kept.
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
    Ok(Box::new(Mysql41))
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
