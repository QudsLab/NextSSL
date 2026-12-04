//! Adapter: HAVAL 4 passes, 128 bits (mikedld/haval C++ header, symbols renamed `nextssl__haval_4_128__*`) -> nextssl `Hash`.
//! Wiring only, no crypto logic. Input longer than 2^32 - 1 bytes is refused (upstream asserts it and would
//! otherwise truncate the bit counter).

use nextssl_core::{Error, Hash, Params, Result};

const OUT_LEN: usize = 16;
const MAX_INPUT: u64 = u32::MAX as u64;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__haval_4_128__shim_hash"]
        pub fn hash(data: *const u8, len: usize, out: *mut u8) -> c_int;
    }
}

struct H;

impl Hash for H {
    fn output_len(&self) -> usize {
        OUT_LEN
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != OUT_LEN {
            return Err(Error::BadOutputLen {
                expected: OUT_LEN,
                got: out.len(),
            });
        }
        if data.len() as u64 > MAX_INPUT {
            return Err(Error::InvalidLength {
                what: "data",
                got: data.len(),
                min: 0,
                max: MAX_INPUT as usize,
            });
        }
        // SAFETY: `out` is valid for OUT_LEN (= 16) writable bytes (checked above); `data` is valid for
        // data.len() readable bytes (non-null even when empty); the callee writes exactly OUT_LEN bytes
        // and reads exactly `len` bytes.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::hash(data.as_ptr(), data.len(), out.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("haval failed"));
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
    fn wrong_output_length_is_refused() {
        let h = new(&Params::new()).unwrap();
        let mut short = vec![0u8; OUT_LEN - 1];
        assert!(matches!(
            h.digest(b"abc", &mut short),
            Err(Error::BadOutputLen { .. })
        ));
        let mut long = vec![0u8; OUT_LEN + 1];
        assert!(matches!(
            h.digest(b"abc", &mut long),
            Err(Error::BadOutputLen { .. })
        ));
    }
}
