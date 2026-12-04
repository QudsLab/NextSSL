//! Adapter: RFC 9380 hash_to_curve for BLS12-381 G2 (blst C, verbatim, symbols renamed `nextssl__h2c_bls12381g2_sha256_sswu__*`) -> nextssl `HashToCurve`.
//! Glue only, no crypto logic. Output: the 96-byte compressed point in the ZCash format used for BLS12-381 (not SEC1).
//! `dst` must be 1..=255 bytes.

use nextssl_core::{Error, HashToCurve, Len, Params, Result, Sizes};

const OUT: usize = 96;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__h2c_bls12381g2_sha256_sswu__shim_h2c"]
        pub fn h2c(
            out: *mut u8,
            msg: *const u8,
            len: usize,
            dst: *const u8,
            dstlen: usize,
            uniform: c_int,
        ) -> c_int;
    }
}

struct H;

#[allow(unsafe_code)]
fn run(msg: &[u8], dst: &[u8], uniform: bool) -> Result<Vec<u8>> {
    Len::range(1, 255).check("dst", dst.len())?;
    let mut out = vec![0u8; OUT];
    // SAFETY: out holds the OUT bytes written; msg and dst are read for their lengths.
    let rc = unsafe {
        ffi::h2c(
            out.as_mut_ptr(),
            msg.as_ptr(),
            msg.len(),
            dst.as_ptr(),
            dst.len(),
            i32::from(uniform),
        )
    };
    if rc != 0 {
        return Err(Error::Backend("hash to curve failed"));
    }
    Ok(out)
}

impl HashToCurve for H {
    fn sizes(&self) -> Sizes {
        Sizes {
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, msg: &[u8], dst: &[u8]) -> Result<Vec<u8>> {
        run(msg, dst, true)
    }

    fn encode(&self, msg: &[u8], dst: &[u8]) -> Result<Vec<u8>> {
        run(msg, dst, false)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn HashToCurve>> {
    Ok(Box::new(H))
}
