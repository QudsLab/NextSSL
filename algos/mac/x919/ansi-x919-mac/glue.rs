//! Adapter: Botan 3.14.1 `X9.19-MAC` (verbatim amalgamation, namespace renamed) -> nextssl `Mac`.
//! ANSI X9.19 retail MAC: single-DES CBC-MAC with a final 3DES (EDE) step; key = K1||K2 (16 bytes), 8-byte tag. Generated wiring, no crypto logic. UNTESTED (not yet compiled).

use core::ffi::c_int;
use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY_LEN: usize = 16;
const TAG_LEN: usize = 8;
const MSG_MAX: usize = 1 << 30;

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__ansi_x919_mac__mac"]
        fn mac(
            key: *const u8,
            keylen: usize,
            msg: *const u8,
            msglen: usize,
            out: *mut u8,
            outlen: usize,
        ) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn run(key: &[u8], msg: &[u8], out: &mut [u8]) -> bool {
        // SAFETY: every pointer comes from a valid slice used only for its length; the callee keeps no pointer and
        // catches every C++ exception.
        unsafe {
            mac(
                key.as_ptr(),
                key.len(),
                msg.as_ptr(),
                msg.len(),
                out.as_mut_ptr(),
                out.len(),
            ) == 0
        }
    }
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        Len::range(0, MSG_MAX).check("data", data.len())?;
        if ffi::run(key.as_bytes(), data, out) {
            Ok(())
        } else {
            out.fill(0);
            Err(Error::Backend("botan mac"))
        }
    }
}

/// Registry constructor (no parameters).
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Impl))
}
