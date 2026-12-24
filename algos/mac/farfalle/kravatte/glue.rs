//! Adapter: Kravatte (XKCP, Farfalle on Keccak-p[1600, 6 rounds]; verbatim C, symbols renamed `nextssl__kravatte__*`) used as a
//! MAC -> nextssl `Mac`. Glue only, no crypto logic. Key 16..=199 bytes (XKCP takes up to 1599 bits), tag
//! 16..=1024 bytes, data at most 2^28 bytes.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY_MIN: usize = 16;
const KEY_MAX: usize = 199;
const TAG_MIN: usize = 16;
const TAG_MAX: usize = 1024;
const DATA_MAX: usize = 1 << 28;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__kravatte__shim_tag"]
        pub fn tag(
            key: *const u8,
            keylen: usize,
            data: *const u8,
            len: usize,
            out: *mut u8,
            outlen: usize,
        ) -> c_int;
        #[cfg(all(test, not(target_family = "wasm")))]
        #[link_name = "nextssl__kravatte__shim_selftest"]
        pub fn selftest() -> c_int;
    }
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY_MIN, KEY_MAX)),
            tag: Some(Len::range(TAG_MIN, TAG_MAX)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(KEY_MIN, KEY_MAX).check("key", key.len())?;
        Len::range(TAG_MIN, TAG_MAX).check("tag", out.len())?;
        Len::range(0, DATA_MAX).check("data", data.len())?;
        // SAFETY: key, data and out are valid for the lengths passed (checked above); the callee keeps no pointer.
        let rc = unsafe {
            ffi::tag(
                key.as_bytes().as_ptr(),
                key.len(),
                data.as_ptr(),
                data.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("Kravatte refused"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Impl))
}

#[cfg(all(test, not(target_family = "wasm")))]
mod xkcp_unit_test {
    #[test]
    #[allow(unsafe_code)]
    fn xkcp_checksum() {
        // SAFETY: no arguments; the harness uses its own buffers (it exits the process on a mismatch).
        assert_eq!(unsafe { super::ffi::selftest() }, 0);
    }
}
