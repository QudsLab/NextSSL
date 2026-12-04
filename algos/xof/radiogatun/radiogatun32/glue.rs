//! Adapter: RadioGatun[32] (public-domain C, verbatim, symbols renamed `nextssl__radiogatun32__*`) -> nextssl `Xof`.
//! Glue only, no crypto logic. Input at most 2^32-1 bytes; output 1 byte or more.

use nextssl_core::{Error, Params, Result, Xof};

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__radiogatun32__shim_squeeze"]
        pub fn squeeze(input: *const u8, len: usize, out: *mut u8, outlen: usize) -> c_int;
    }
}

struct X;

impl Xof for X {
    #[allow(unsafe_code)]
    fn squeeze(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Err(Error::InvalidInput("output must not be empty"));
        }
        if data.len() as u64 > u32::MAX as u64 {
            return Err(Error::InvalidInput("input longer than 2^32-1 bytes"));
        }
        // SAFETY: data is read for its length and out written for its length.
        let rc = unsafe { ffi::squeeze(data.as_ptr(), data.len(), out.as_mut_ptr(), out.len()) };
        if rc != 0 {
            return Err(Error::Backend("radiogatun failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Xof>> {
    Ok(Box::new(X))
}
