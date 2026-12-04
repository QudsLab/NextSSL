//! Adapter: Crypto++ Hash_DRBG (SP 800-90A, SHA-256; verbatim C++, symbols renamed) -> nextssl `Drbg`.
//! Glue only, no crypto logic. Entropy 32..=256 bytes, nonce 16..=64, personalization and additional input 0..=256,
//! request 1..=65536 bytes.

use core::ffi::c_void;
use nextssl_core::{Drbg, Error, Len, Params, Result, Sizes};

const ENTROPY_MIN: usize = 32;
const ENTROPY_MAX: usize = 256;
const NONCE_MIN: usize = 16;
const NONCE_MAX: usize = 64;
const ADD_MAX: usize = 256;
const MAX_REQUEST: usize = 1 << 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};
    extern "C" {
        #[link_name = "nextssl__hash_drbg_sha256__new"]
        pub fn new(
            e: *const u8,
            elen: usize,
            n: *const u8,
            nlen: usize,
            s: *const u8,
            slen: usize,
        ) -> *mut c_void;
        #[link_name = "nextssl__hash_drbg_sha256__reseed"]
        pub fn reseed(
            d: *mut c_void,
            e: *const u8,
            elen: usize,
            a: *const u8,
            alen: usize,
        ) -> c_int;
        #[link_name = "nextssl__hash_drbg_sha256__generate"]
        pub fn generate(
            d: *mut c_void,
            a: *const u8,
            alen: usize,
            out: *mut u8,
            len: usize,
        ) -> c_int;
        #[link_name = "nextssl__hash_drbg_sha256__free"]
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
            seed: Some(Len::range(ENTROPY_MIN, ENTROPY_MAX)),
            ..Sizes::NONE
        }
    }

    fn security_strength(&self) -> usize {
        128
    }

    fn max_request_len(&self) -> usize {
        MAX_REQUEST
    }

    #[allow(unsafe_code)]
    fn instantiate(&mut self, entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Result<()> {
        Len::range(ENTROPY_MIN, ENTROPY_MAX).check("entropy", entropy.len())?;
        Len::range(NONCE_MIN, NONCE_MAX).check("nonce", nonce.len())?;
        Len::range(0, ADD_MAX).check("personalization", personalization.len())?;
        // SAFETY: every pointer is a live slice passed with its length; the object copies what it keeps.
        let d = unsafe {
            ffi::new(
                entropy.as_ptr(),
                entropy.len(),
                nonce.as_ptr(),
                nonce.len(),
                personalization.as_ptr(),
                personalization.len(),
            )
        };
        let d = core::ptr::NonNull::new(d).ok_or(Error::Backend("hash-drbg instantiate failed"))?;
        self.state = Some(State(d));
        Ok(())
    }

    #[allow(unsafe_code)]
    fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<()> {
        let state = self.state.as_mut().ok_or(Error::NotInstantiated)?;
        Len::range(ENTROPY_MIN, ENTROPY_MAX).check("entropy", entropy.len())?;
        Len::range(0, ADD_MAX).check("additional input", additional.len())?;
        // SAFETY: the object is live; the slices are read only during the call.
        let rc = unsafe {
            ffi::reseed(
                state.0.as_ptr(),
                entropy.as_ptr(),
                entropy.len(),
                additional.as_ptr(),
                additional.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("hash-drbg reseed failed"));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn generate(&mut self, additional: &[u8], out: &mut [u8]) -> Result<()> {
        let state = self.state.as_mut().ok_or(Error::NotInstantiated)?;
        Len::range(0, ADD_MAX).check("additional input", additional.len())?;
        Len::range(1, MAX_REQUEST).check("output", out.len())?;
        // SAFETY: the object is live; out is writable and additional readable for their lengths.
        let rc = unsafe {
            ffi::generate(
                state.0.as_ptr(),
                additional.as_ptr(),
                additional.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("hash-drbg generate failed"));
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

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn cavp_vectors_from_cryptopp_validat3() {
        for v in [
            [
                "f05bab56c7ac6eeb31a0cf8a8a062a49179acf3c5b204d60dd7a3eb78f5d8e3b",
                "a14508534168b688f05f1e419c88cc30",
                "a03472f40459e287eacb2132c0b654027da3e66925b4212554c448188c0e8601",
                "72d402a2597b98a3b8f50b716c63c6dba73a07e65489063f02c532f5dac4d418",
                "b30d28afa4116bbc136e6509b582a693bc91714046aa3c66b677b3eff9adfd49",
                "77fd1d68d6a4ddd5f327252d3f6bdfee8c35ced383beafc93277eff21b6ff41b",
                "59a01ff86a58721e85d2f83f7399f1964e27f87fcd1bf5c1ebf337109b13bd24",
                "ff2796385c32bf843dfabbf03e705a39cba34cf14faec30563df5addbd2d3583f57e05f940305618f200881403c2d9813639e66755dcfc4e88ea71ddb2252e09914940ebe23d6344a0f4db5ee839e670ec47243fa0fcf51361ce5398aabfb4191bfed500e1033a7654ffd724705e8cb2417d920a2f4f27b845137ffb8790a949",
            ],
            [
                "fe615079f1ad2a71ea7f0f5a1434eec84635544a956a4fbd64ffbaf61d346183",
                "9da78756b74917024cd20065119be87e",
                "775dbf32f35cf351f4b81cd3fa7f650bcf3188a125570cddacaafea17b3b29bc",
                "18897bd83eff38abb56e82a81b8c5e593c3d85622ae288e5b2c6c5d2ad7dc945",
                "ef96c79cb1731d82850a6bca9b5c3439bad34e4d826f359f615cf6f2a33e9105",
                "af25c46e21fcc3af1fbbf876b457ab1a940a85164781a4abdac8abcad084daae",
                "595b4494388636ff8e451a0c42c8cc2106383ac5a63096b91481b3a12bc8cdf6",
                "8b1c9c76c49b3baefd6eeb6cffa3a1033a8caf09febd4400fc0fd3a8269cee01ace3730ebeda9ac623446da1569429ec4bcd01843225ef00910bccf3063b80f546acd2ed5f702b562f210ae9808738adb02aeb27f2d9202a660ef5c9204ab43cced62497dbb1ed94126a2f03984ad4d172f37a66747e2a5bdeef43bcb98c4901",
            ],
        ] {
            let [e1, nonce, pers, e2, a1, a2, a3, want] = v.map(hex);
            let mut g = new(&Params::new()).unwrap();
            g.instantiate(&e1, &nonce, &pers).unwrap();
            g.reseed(&e2, &a1).unwrap();
            let mut out = vec![0u8; want.len()];
            g.generate(&a2, &mut out).unwrap();
            g.generate(&a3, &mut out).unwrap();
            assert_eq!(out, want);
            g.uninstantiate();
            assert_eq!(g.generate(&[], &mut out), Err(Error::NotInstantiated));
        }
    }
}
