//! Adapter: xoroshiro128+ as published in 2016 (shifts 55, 14, 36; verbatim C, symbols renamed `nextssl__xoroshiro128_plus_2016_55_14_36__*`) -> nextssl `Prng`.
//!
//! NOT A CRYPTOGRAPHIC GENERATOR. Deterministic and predictable from a few outputs; reachable through the
//! root API only. Use it for reproducible simulation and test data, never for keys, nonces, salts or tokens.
//! Seed: exactly 16 bytes (public by contract). Output: little-endian words, 1 byte to 256 MiB per call, a
//! shorter request is a prefix of a longer one. All-zero seeds are refused (the generator would stay at zero).

use nextssl_core::{Error, Len, Params, Prng, Result, Sizes};
use std::sync::Mutex;

const SEED_LEN: usize = 16;
const MAX_OUT: usize = 1 << 28;

/// The upstream state is a C global: one call at a time.
static LOCK: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    extern "C" {
        #[link_name = "nextssl__xoroshiro128_plus_2016_55_14_36__ns_fill"]
        pub fn fill(seed: *const u8, out: *mut u8, len: usize) -> i32;
    }
}

struct Impl;

impl Prng for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            seed: Some(Len::fixed(SEED_LEN)),
            out: Some(Len::range(1, MAX_OUT)),
            ..Sizes::NONE
        }
    }

    fn generate(&self, seed: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(SEED_LEN).check("seed", seed.len())?;
        Len::range(1, MAX_OUT).check("out", out.len())?;
        if seed.iter().all(|&b| b == 0) {
            return Err(Error::InvalidInput(
                "all-zero seed is not allowed for this generator",
            ));
        }
        let _g = LOCK
            .lock()
            .map_err(|_| Error::Backend("generator lock poisoned"))?;
        // SAFETY: seed is valid for its checked 16 bytes (read only); out is valid for out.len() writable bytes;
        // the callee keeps no pointer and the global state is guarded by LOCK.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::fill(seed.as_ptr(), out.as_mut_ptr(), out.len()) };
        if rc != 0 {
            return Err(Error::Backend("generator failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Prng>> {
    Ok(Box::new(Impl))
}
