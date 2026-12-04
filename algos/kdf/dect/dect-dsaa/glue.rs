//! Adapter: DECT Standard Authentication Algorithm (libdect dsaa.c, verbatim C, symbols renamed `nextssl__dect_dsaa__*`) -> nextssl
//! `Kdf`. Glue only, no crypto logic. BROKEN (Lucks, Schuler, Tews, Weinmann, Wenzel 2009): root API only.
//! `ikm` = 16-byte key (UAK or session key), `salt` = 8-byte random challenge, no `info`; the output is the 16-byte value E.
//! (A11 and A21 are E; A12 and A22 are parts of it.)

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const KEY: usize = 16;
const RAND: usize = 8;
const OUT: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__dect_dsaa__shim_derive"]
        pub fn derive(key: *const u8, rnd: *const u8, out: *mut u8) -> c_int;
    }
}

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY)),
            salt: Some(Len::fixed(RAND)),
            info: Some(Len::fixed(0)),
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY).check("ikm", ikm.len())?;
        Len::fixed(RAND).check("salt", salt.len())?;
        if !info.is_empty() {
            return Err(Error::InvalidInput("this function has no info input"));
        }
        Len::fixed(OUT).check("out", out.len())?;
        // SAFETY: ikm has KEY bytes, salt RAND bytes and out OUT bytes (checked).
        let rc = unsafe { ffi::derive(ikm.as_bytes().as_ptr(), salt.as_ptr(), out.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("dsaa failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Impl))
}
