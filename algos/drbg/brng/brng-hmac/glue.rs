//! Adapter: bee2 brng-hmac (STB 34.101.47 brng, HMAC mode; verbatim C, symbols renamed `nextssl__brng_hmac__*`) -> nextssl `Drbg`.
//! Glue only, no crypto logic. Entropy input = the HMAC key (32..=64 bytes), nonce = the synchro value (1..=64 bytes). No additional input.
//! The standard defines no reseed: `reseed` returns `Unsupported` (instantiate again). A personalization string is rejected.

use nextssl_core::{Drbg, Error, Len, Params, Result, Sizes, Zeroizing};

const MAX_REQUEST: usize = 1 << 16;
/// bee2 state, in 64-bit words; `shim_start` checks it against `brngHMAC_keep()`.
const STATE_WORDS: usize = 128;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__brng_hmac__shim_start"]
        pub fn start(
            state: *mut u64,
            cap: usize,
            key: *const u8,
            keylen: usize,
            iv: *const u8,
            ivlen: usize,
        ) -> c_int;
        #[link_name = "nextssl__brng_hmac__shim_generate"]
        pub fn generate(state: *mut u64, buf: *mut u8, len: usize);
    }
}

struct G {
    state: Option<Zeroizing<Vec<u64>>>,
}

impl Drbg for G {
    fn sizes(&self) -> Sizes {
        Sizes {
            seed: Some(Len::range(32, 64)),
            ..Sizes::NONE
        }
    }

    fn security_strength(&self) -> usize {
        256
    }

    fn max_request_len(&self) -> usize {
        MAX_REQUEST
    }

    fn instantiate(&mut self, entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Result<()> {
        Len::range(32, 64).check("entropy", entropy.len())?;
        Len::range(1, 64).check("nonce", nonce.len())?;
        Len::fixed(0).check("personalization (unsupported)", personalization.len())?;
        let mut state = Zeroizing::new(vec![0u64; STATE_WORDS]);
        // SAFETY: state holds STATE_WORDS 64-bit words (its byte size is passed and checked by the callee); key and iv
        // are live slices with their lengths; the callee copies them (iv is at most 64 bytes) and keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::start(
                state.as_mut_ptr(),
                STATE_WORDS * 8,
                entropy.as_ptr(),
                entropy.len(),
                nonce.as_ptr(),
                nonce.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("brng start failed"));
        }
        self.state = Some(state);
        Ok(())
    }

    fn reseed(&mut self, _entropy: &[u8], _additional: &[u8]) -> Result<()> {
        Err(Error::Unsupported)
    }

    fn generate(&mut self, additional: &[u8], out: &mut [u8]) -> Result<()> {
        let state = self.state.as_mut().ok_or(Error::NotInstantiated)?;
        Len::range(1, MAX_REQUEST).check("output", out.len())?;
        Len::fixed(0).check("additional input (unsupported)", additional.len())?;
        // SAFETY: state was initialised by `start`; out is a live mutable slice of the given length.
        #[allow(unsafe_code)]
        unsafe {
            ffi::generate(state.as_mut_ptr(), out.as_mut_ptr(), out.len())
        };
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

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn stb_34_101_47_vector() {
        let mut g = new(&Params::new()).unwrap();
        let mut out = [0u8; 1];
        assert_eq!(g.generate(&[], &mut out), Err(Error::NotInstantiated));
        g.instantiate(
            &hex("e9dee72c8f0c0fa62ddb49f46f73964706075316ed247a3739cba38303a98bf6"),
            &hex("be32971343fc9a48a02a885f194b09a17ecda4d01544af8ca58450bf66d2e88a"),
            &[],
        )
        .unwrap();
        let want = hex("af907a0e470a3a1b268eccccc0b90f239fe94a2dc6e014179fc789cb3c3887e4695c6b96b84948f8d76924e22260859db9b5fe757beda2e17103ee44655a9fef648077ccc5002e0561c6ef512c513b8c24b4f3a157221cfbc1597e969778c1e4");
        let x = hex("");
        let mut got = vec![0u8; want.len()];
        for (i, block) in got.chunks_mut(32).enumerate() {
            let add: &[u8] = if x.is_empty() {
                &[]
            } else {
                &x[32 * i..32 * i + block.len()]
            };
            g.generate(add, block).unwrap();
        }
        assert_eq!(got, want);
        g.uninstantiate();
        assert_eq!(g.generate(&[], &mut out), Err(Error::NotInstantiated));
    }
}
