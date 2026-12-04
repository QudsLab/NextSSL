//! Adapter: Botan 3.14.1 `Comb4P(SHA-1,RIPEMD-160)` (verbatim amalgamation, namespace renamed) -> nextssl `Hash`.
//! Comb4P(SHA-1, RIPEMD-160): a 4-round Feistel combiner of two hashes; output 40 bytes. Generated wiring, no crypto logic. UNTESTED (not yet compiled).

use core::ffi::c_int;
use nextssl_core::{Error, Hash, Len, Params, Result};

const OUT: usize = 40;
const MSG_MAX: usize = 1 << 30;

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__comb4p_sha1_rmd160__hash"]
        fn hash(msg: *const u8, msglen: usize, out: *mut u8, outlen: usize) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn run(msg: &[u8], out: &mut [u8]) -> bool {
        // SAFETY: every pointer comes from a valid slice used only for its length; the callee keeps no pointer and
        // catches every C++ exception.
        unsafe { hash(msg.as_ptr(), msg.len(), out.as_mut_ptr(), out.len()) == 0 }
    }
}

struct Impl;

impl Hash for Impl {
    fn output_len(&self) -> usize {
        OUT
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(OUT).check("out", out.len())?;
        Len::range(0, MSG_MAX).check("data", data.len())?;
        if ffi::run(data, out) {
            Ok(())
        } else {
            Err(Error::Backend("botan hash"))
        }
    }
}

/// Registry constructor (no parameters).
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(Impl))
}
