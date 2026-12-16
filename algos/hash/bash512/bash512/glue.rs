//! Adapter: bash512 = bee2 `bashHash` at level 256 (verbatim C, symbols renamed `nextssl__bash512__*`) -> nextssl `Hash`.
//! Wiring only, no crypto logic.

use nextssl_core::{Error, Hash, Params, Result};

/// Security level l of STB 34.101.77; the hash is 2l bits.
const LEVEL: usize = 256;
const OUT_LEN: usize = 64;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_void;
    extern "C" {
        /// `err_t bashHash(octet hash[], size_t l, const void* src, size_t count)`; 0 = ERR_OK.
        #[link_name = "nextssl__bash512__bashHash"]
        pub fn hash(out: *mut u8, level: usize, input: *const c_void, len: usize) -> u32;
    }
}

struct H;

impl Hash for H {
    fn output_len(&self) -> usize {
        OUT_LEN
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != OUT_LEN {
            return Err(Error::InvalidLength {
                what: "out",
                got: out.len(),
                min: OUT_LEN,
                max: OUT_LEN,
            });
        }
        // SAFETY: out is valid for OUT_LEN bytes (checked above); data for data.len() bytes.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::hash(out.as_mut_ptr(), LEVEL, data.as_ptr().cast(), data.len()) };
        if rc != 0 {
            return Err(Error::Backend("hash failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(H))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_length_checked() {
        let h = new(&Params::new()).unwrap();
        let mut a = vec![0u8; OUT_LEN];
        let mut b = vec![0u8; OUT_LEN];
        h.digest(b"abc", &mut a).unwrap();
        h.digest(b"abc", &mut b).unwrap();
        assert_eq!(a, b);
        let mut c = vec![0u8; OUT_LEN];
        h.digest(b"abd", &mut c).unwrap();
        assert_ne!(a, c);
        assert!(h.digest(b"abc", &mut [0u8; OUT_LEN + 1]).is_err());
    }
}
