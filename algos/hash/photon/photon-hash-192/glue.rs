//! Adapter: PHOTON-192 hash (Guo-Peyrin-Poschmann, CRYPTO 2011; designers' reference photon.c built with -D_PHOTON192_,
//! verbatim, symbols renamed `nextssl__photon_hash_192__*`) -> nextssl `Hash`. Output 24 bytes. The reference keeps global state,
//! so calls are serialised. Generated wiring, no crypto logic. UNTESTED (not yet compiled).

use core::ffi::c_int;
use nextssl_core::{Error, Hash, Len, Params, Result};
use std::sync::Mutex;

const OUT: usize = 24;
/// The reference takes the message length in bits as a C int.
const MSG_MAX: usize = (i32::MAX as usize) / 8;
static LOCK: Mutex<()> = Mutex::new(());

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__photon_hash_192__shim_hash"]
        fn hash(msg: *const u8, msglen: usize, out: *mut u8, outlen: usize) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn run(msg: &[u8], out: &mut [u8]) -> bool {
        // SAFETY: every pointer comes from a valid slice used only for its length; no pointer is kept.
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
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if ffi::run(data, out) {
            Ok(())
        } else {
            Err(Error::Backend("photon"))
        }
    }
}

/// Registry constructor (no parameters).
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(Impl))
}
