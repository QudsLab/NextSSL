//! Adapter: GNU coreutils `sysv_sum_stream` (the `sum -s` checksum; verbatim C, symbols renamed `nextssl__sysv_sum__*`) -> nextssl `Checksum`.
//! NON-CRYPTOGRAPHIC; reachable through the root API only. Output: the 16-bit sum, big-endian.

use nextssl_core::{Checksum, Error, Len, Params, Result, Sizes};

const OUT: usize = 2;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__sysv_sum__shim_sum"]
        pub fn sum(data: *const u8, len: usize, out: *mut u8) -> c_int;
    }
}

struct Impl;

impl Checksum for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn checksum(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(OUT).check("out", out.len())?;
        // SAFETY: data is read for its length only; out has exactly the 2 bytes written; no pointer is kept.
        let rc = unsafe { ffi::sum(data.as_ptr(), data.len(), out.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("sum failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Checksum>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values printed by `sum -s` (GNU coreutils) for the same bytes.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn matches_the_coreutils_command() {
        let c = new(&Params::new()).unwrap();
        let long = vec![0xffu8; 100_000];
        for (data, want) in [
            (&b"abc"[..], 294u16),
            (&b"123456789"[..], 477),
            (&long[..], 6885),
        ] {
            let mut out = [0u8; OUT];
            c.checksum(data, &mut out).unwrap();
            assert_eq!(u16::from_be_bytes(out), want);
        }
    }
}
