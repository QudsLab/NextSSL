//! Adapter: Crypto++ X917RNG (ANSI X9.17 appendix C generator over three-key Triple DES; verbatim C++, symbols
//! renamed) -> nextssl `Drbg`. Glue only, no crypto logic. LEGACY. Entropy = 24-byte key || 8-byte seed; nonce = the
//! 8-byte deterministic time vector (the clock is never read). No personalization, reseed or additional input.

use core::ffi::c_void;
use nextssl_core::{Drbg, Error, Len, Params, Result, Sizes};

const ENTROPY: usize = 32;
const DT: usize = 8;
const MAX_REQUEST: usize = 1 << 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};
    extern "C" {
        #[link_name = "nextssl__ansi_x917_rng_3des__new"]
        pub fn new(key: *const u8, seed: *const u8, dt: *const u8) -> *mut c_void;
        #[link_name = "nextssl__ansi_x917_rng_3des__generate"]
        pub fn generate(d: *mut c_void, out: *mut u8, len: usize) -> c_int;
        #[link_name = "nextssl__ansi_x917_rng_3des__free"]
        pub fn free(d: *mut c_void);
    }
}

/// Sole owner of one C++ DRBG object.
struct State(core::ptr::NonNull<c_void>);

// SAFETY: the object is owned by exactly one `State`, has no thread affinity and no shared state; it is only used
// through `&mut` and freed once.
#[allow(unsafe_code)]
unsafe impl Send for State {}

impl Drop for State {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `new` and is freed only here.
        #[allow(unsafe_code)]
        unsafe {
            ffi::free(self.0.as_ptr())
        };
    }
}

struct G {
    state: Option<State>,
}

impl Drbg for G {
    fn sizes(&self) -> Sizes {
        Sizes {
            seed: Some(Len::fixed(ENTROPY)),
            ..Sizes::NONE
        }
    }

    fn security_strength(&self) -> usize {
        112
    }

    fn max_request_len(&self) -> usize {
        MAX_REQUEST
    }

    #[allow(unsafe_code)]
    fn instantiate(&mut self, entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Result<()> {
        Len::fixed(ENTROPY).check("entropy", entropy.len())?;
        Len::fixed(DT).check("nonce (time vector)", nonce.len())?;
        Len::fixed(0).check("personalization (unsupported)", personalization.len())?;
        // SAFETY: entropy has 32 bytes (24 key, 8 seed) and nonce 8 (checked); the object copies them.
        let d = unsafe { ffi::new(entropy.as_ptr(), entropy[24..].as_ptr(), nonce.as_ptr()) };
        let d = core::ptr::NonNull::new(d).ok_or(Error::Backend("x9.17 instantiate failed"))?;
        self.state = Some(State(d));
        Ok(())
    }

    fn reseed(&mut self, _entropy: &[u8], _additional: &[u8]) -> Result<()> {
        Err(Error::Unsupported)
    }

    #[allow(unsafe_code)]
    fn generate(&mut self, additional: &[u8], out: &mut [u8]) -> Result<()> {
        let state = self.state.as_mut().ok_or(Error::NotInstantiated)?;
        Len::fixed(0).check("additional input (unsupported)", additional.len())?;
        Len::range(1, MAX_REQUEST).check("output", out.len())?;
        // SAFETY: the object is live; out is writable for its length.
        let rc = unsafe { ffi::generate(state.0.as_ptr(), out.as_mut_ptr(), out.len()) };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("x9.17 generate failed"));
        }
        Ok(())
    }

    fn uninstantiate(&mut self) {
        self.state = None;
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Drbg>> {
    Ok(Box::new(G { state: None }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(miri, ignore)]
    fn deterministic_for_the_same_inputs() {
        let run = || {
            let mut g = new(&Params::new()).unwrap();
            g.instantiate(&[7; 32], &[1; 8], &[]).unwrap();
            let mut out = [0u8; 40];
            g.generate(&[], &mut out).unwrap();
            out
        };
        assert_eq!(run(), run());
    }
}
