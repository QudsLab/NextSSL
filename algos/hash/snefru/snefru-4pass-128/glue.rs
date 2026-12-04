//! Adapter: Snefru 2.5a (4 passes, 128-bit output; Ralph C. Merkle, Xerox, COAST archive snefru.c, verbatim C, symbols renamed `nextssl__snefru_4pass_128__*`) -> nextssl `Hash`.
//! Glue only, no crypto logic. One-shot digest of 16 bytes; the chunk loop is in shim.c.

use nextssl_core::{Error, Hash, Params, Result};

const OUT_LEN: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    extern "C" {
        #[link_name = "nextssl__snefru_4pass_128__shim_hash"]
        pub fn hash(data: *const u8, len: usize, out: *mut u8) -> core::ffi::c_int;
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
        // The upstream keeps a 64-bit bit counter and aborts on overflow: refuse inputs whose bit length does not fit.
        if (data.len() as u64).checked_mul(8).is_none() {
            return Err(Error::InvalidInput(
                "message too long: bit length does not fit 64 bits",
            ));
        }
        // SAFETY: data is valid for data.len() bytes and only read; out is valid for OUT_LEN bytes (checked above), the
        // number the shim writes; the callee keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::hash(data.as_ptr(), data.len(), out.as_mut_ptr()) };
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
        assert!(h.digest(b"abc", &mut [0u8; OUT_LEN - 1]).is_err());
    }
}
