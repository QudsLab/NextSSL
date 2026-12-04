//! Adapter: bee2 brng-ctr (STB 34.101.47 brng, CTR mode; verbatim C, symbols renamed `nextssl__brng_ctr__*`) -> nextssl `Drbg`.
//! Glue only, no crypto logic. Entropy input = the 32-byte key, nonce = the 32-byte synchro value. Additional input is empty or exactly as long as the
//! request (it is the `X` buffer of the mode).
//! The standard defines no reseed: `reseed` returns `Unsupported` (instantiate again). A personalization string is rejected.

use nextssl_core::{Drbg, Error, Len, Params, Result, Sizes, Zeroizing};

const MAX_REQUEST: usize = 1 << 16;
/// bee2 state, in 64-bit words; `shim_start` checks it against `brngCTR_keep()`.
const STATE_WORDS: usize = 128;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__brng_ctr__shim_start"]
        pub fn start(
            state: *mut u64,
            cap: usize,
            key: *const u8,
            keylen: usize,
            iv: *const u8,
            ivlen: usize,
        ) -> c_int;
        #[link_name = "nextssl__brng_ctr__shim_generate"]
        pub fn generate(state: *mut u64, buf: *mut u8, len: usize);
    }
}

struct G {
    state: Option<Zeroizing<Vec<u64>>>,
}

impl Drbg for G {
    fn sizes(&self) -> Sizes {
        Sizes {
            seed: Some(Len::fixed(32)),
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
        Len::fixed(32).check("entropy", entropy.len())?;
        Len::fixed(32).check("nonce", nonce.len())?;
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
        if additional.is_empty() {
            out.fill(0);
        } else {
            Len::fixed(out.len()).check("additional input", additional.len())?;
            out.copy_from_slice(additional);
        }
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
        let want = hex("1f66b5b84b7339674533f0329c74f21834281fed0732429e0c79235fc273e2694c0e74b2cd5811ad21f23de7e0fa742c3ed6ec483c461ce15c33a77aa308b7d20f51d91347617c20bd4ab07aef4f26a1ad1362a8f9a3d42fbe1b8e6f1c88aad5");
        let x = hex("b194bac80a08f53b366d008e584a5de48504fa9d1bb6c7ac252e72c202fdce0d5be3d61217b96181fe6786ad716b890b5cb0c0ff33c356b835c405aed8e07f99e12bdc1ae28257ec703fccf095ee8df1c1ab76389fe678caf7c6f860d5bb9c4f");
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
