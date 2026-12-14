//! Adapter: wolfCrypt `wc_SSH_KDF` (RFC 4253 section 7.2 / SP 800-135 SSH KDF; verbatim C, symbols renamed
//! `nextssl__kdf_ssh__*`) -> nextssl `Kdf`. Glue only, no crypto logic. Key = the shared secret K as a big-endian integer (encoded
//! as an mpint by the library), salt = the exchange hash H, info = the session identifier. Enum parameters `hash`
//! (default "sha256") and `key_id` ("A".."F", default "A").

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const IKM_MIN: usize = 1;
const IKM_MAX: usize = 1024;
const SALT_MIN: usize = 1;
const SALT_MAX: usize = 64;
const INFO_MIN: usize = 1;
const INFO_MAX: usize = 64;
const OUT_MAX: usize = 1024;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__kdf_ssh__shim_derive"]
        pub fn derive(
            sel: c_int,
            sel2: c_int,
            out: *mut u8,
            outlen: usize,
            ikm: *const u8,
            ikmlen: usize,
            salt: *const u8,
            saltlen: usize,
            info: *const u8,
            infolen: usize,
        ) -> c_int;
    }
}

struct Impl {
    hash: i32,
    second: i32,
}

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(IKM_MIN, IKM_MAX)),
            salt: Some(Len::range(SALT_MIN, SALT_MAX)),
            info: Some(Len::range(INFO_MIN, INFO_MAX)),
            out: Some(Len::range(1, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(IKM_MIN, IKM_MAX).check("key", ikm.len())?;
        Len::range(SALT_MIN, SALT_MAX).check("salt", salt.len())?;
        Len::range(INFO_MIN, INFO_MAX).check("info", info.len())?;
        Len::range(1, OUT_MAX).check("out", out.len())?;
        // SAFETY: every pointer is a live slice passed with its length (checked above); out is writable for its length.
        let rc = unsafe {
            ffi::derive(
                self.hash,
                self.second,
                out.as_mut_ptr(),
                out.len(),
                ikm.as_bytes().as_ptr(),
                ikm.len(),
                salt.as_ptr(),
                salt.len(),
                info.as_ptr(),
                info.len(),
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::InvalidInput("derivation refused for these lengths"));
        }
        Ok(())
    }
}

/// Registry constructor. Optional enum parameters `hash` and `key_id`.
pub fn new(params: &Params) -> Result<Box<dyn Kdf>> {
    let hash = match params.opt_str("hash")? {
        None => 1,
        Some(h) => ["sha1", "sha256", "sha384", "sha512"]
            .iter()
            .position(|v| *v == h)
            .ok_or(Error::ParamOutOfRange("hash"))? as i32,
    };
    let second = match params.opt_str("key_id")? {
        None => 0,
        Some(k) => ["A", "B", "C", "D", "E", "F"]
            .iter()
            .position(|v| *v == k)
            .ok_or(Error::ParamOutOfRange("key_id"))? as i32,
    };
    Ok(Box::new(Impl { hash, second }))
}
