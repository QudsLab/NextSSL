//! Adapter: mbed TLS CTR_DRBG (SP 800-90A, AES-256 with derivation function; verbatim C, symbols renamed
//! `nextssl__ctr_drbg_aes256__*`) -> nextssl `Drbg`. Glue only, no crypto logic. Entropy 32..=256 bytes, nonce 0..=64, personalization
//! 0..=64, additional input 0..=256, request 1..=1024. After the library's reseed interval (10000 requests) `generate`
//! returns `ReseedRequired`.

use nextssl_core::{Drbg, Error, Len, Params, Result, Sizes, Zeroizing};

const ENTROPY_MIN: usize = 32;
const ENTROPY_MAX: usize = 256;
const NONCE_MAX: usize = 64;
const PERS_MAX: usize = 64;
const ADD_MAX: usize = 256;
const MAX_REQUEST: usize = 1024;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__ctr_drbg_aes256__shim_size"]
        pub fn size() -> usize;
        #[link_name = "nextssl__ctr_drbg_aes256__shim_seed"]
        pub fn seed(
            mem: *mut u64,
            cap: usize,
            entropy: *const u8,
            elen: usize,
            nonce: *const u8,
            nlen: usize,
            pers: *const u8,
            plen: usize,
        ) -> c_int;
        #[link_name = "nextssl__ctr_drbg_aes256__shim_reseed"]
        pub fn reseed(
            mem: *mut u64,
            entropy: *const u8,
            elen: usize,
            add: *const u8,
            alen: usize,
        ) -> c_int;
        #[link_name = "nextssl__ctr_drbg_aes256__shim_generate"]
        pub fn generate(
            mem: *mut u64,
            out: *mut u8,
            len: usize,
            add: *const u8,
            alen: usize,
        ) -> c_int;
        #[link_name = "nextssl__ctr_drbg_aes256__shim_free"]
        pub fn free(mem: *mut u64);
    }
}

/// An initialised library context in an owned, never moving heap buffer.
struct State(Zeroizing<Vec<u64>>);

impl Drop for State {
    fn drop(&mut self) {
        // SAFETY: the buffer holds a context initialised by `seed`.
        #[allow(unsafe_code)]
        unsafe {
            ffi::free(self.0.as_mut_ptr())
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
        256
    }

    fn max_request_len(&self) -> usize {
        MAX_REQUEST
    }

    #[allow(unsafe_code)]
    fn instantiate(&mut self, entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Result<()> {
        Len::range(ENTROPY_MIN, ENTROPY_MAX).check("entropy", entropy.len())?;
        Len::range(0, NONCE_MAX).check("nonce", nonce.len())?;
        Len::range(0, PERS_MAX).check("personalization", personalization.len())?;
        // SAFETY: no arguments; returns the byte size of the C context.
        let bytes = unsafe { ffi::size() };
        let mut mem = Zeroizing::new(vec![0u64; bytes.div_ceil(8)]);
        let cap = mem.len() * 8;
        // SAFETY: mem has `cap` bytes, 8-byte aligned; the other pointers are live slices with their lengths, read
        // only during the call.
        let rc = unsafe {
            ffi::seed(
                mem.as_mut_ptr(),
                cap,
                entropy.as_ptr(),
                entropy.len(),
                nonce.as_ptr(),
                nonce.len(),
                personalization.as_ptr(),
                personalization.len(),
            )
        };
        let state = State(mem);
        if rc != 0 {
            return Err(Error::Backend("ctr-drbg instantiate failed"));
        }
        self.state = Some(state);
        Ok(())
    }

    #[allow(unsafe_code)]
    fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<()> {
        let state = self.state.as_mut().ok_or(Error::NotInstantiated)?;
        Len::range(ENTROPY_MIN, ENTROPY_MAX).check("entropy", entropy.len())?;
        Len::range(0, ADD_MAX).check("additional input", additional.len())?;
        // SAFETY: the context is initialised; the slices are live and read only during the call.
        let rc = unsafe {
            ffi::reseed(
                state.0.as_mut_ptr(),
                entropy.as_ptr(),
                entropy.len(),
                additional.as_ptr(),
                additional.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("ctr-drbg reseed failed"));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn generate(&mut self, additional: &[u8], out: &mut [u8]) -> Result<()> {
        let state = self.state.as_mut().ok_or(Error::NotInstantiated)?;
        Len::range(0, ADD_MAX).check("additional input", additional.len())?;
        Len::range(1, MAX_REQUEST).check("output", out.len())?;
        // SAFETY: the context is initialised; out is writable for its length, additional readable for its length.
        let rc = unsafe {
            ffi::generate(
                state.0.as_mut_ptr(),
                out.as_mut_ptr(),
                out.len(),
                additional.as_ptr(),
                additional.len(),
            )
        };
        match rc {
            0 => Ok(()),
            1 => Err(Error::ReseedRequired),
            _ => Err(Error::Backend("ctr-drbg generate failed")),
        }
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
    fn mbedtls_suite_vectors() {
        for (pers, entropy, add1, add2, want) in [
            (
                "202122232425262728292a2b2c2d2e2f",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
                "",
                "",
                "8da6cc59e703ced07d58d96e5b6d7836c32599735b734f88c1a73b53c7a6d82e",
            ),
            (
                "202122232425262728292a2b2c2d2e2f",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
                "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
                "81daaf9800c34ff0a104e51d87e36f5b17eb14b9abc5064cadda976ec4f77d34",
            ),
            (
                "202122232425262728292a2b2c2d2e2f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
                "",
                "",
                "bb2a0f5f0ca6d30634ba6068eb94aae8701437db7223a1b5afe8771547da3cee",
            ),
            (
                "202122232425262728292a2b2c2d2e2f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
                "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
                "98a28e3b1ba363c9daf0f6887a1cf52b833d3354d77a7c10837dd63dd2e645f8",
            ),
        ] {
            let mut g = new(&Params::new()).unwrap();
            g.instantiate(&hex(entropy), &[], &hex(pers)).unwrap();
            let mut out = vec![0u8; want.len() / 2];
            g.generate(&hex(add1), &mut out).unwrap();
            g.generate(&hex(add2), &mut out).unwrap();
            assert_eq!(out, hex(want));
            g.uninstantiate();
            assert_eq!(g.generate(&[], &mut out), Err(Error::NotInstantiated));
        }
    }

    /// NIST ACVP-Server sample vectors (kat/acvp.json, see its "source" and "procedure"), every test case.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn acvp_vectors() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/acvp.json")).unwrap();
        let h = |v: &serde_json::Value, k: &str| hex(v[k].as_str().unwrap());
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let pr = v["pred_resistance"].as_bool().unwrap();
            let mut g = new(&Params::new()).unwrap();
            g.instantiate(&h(v, "entropy_hex"), &h(v, "nonce_hex"), &h(v, "pers_hex"))
                .unwrap();
            let mut out = vec![0u8; v["out_len"].as_u64().unwrap() as usize];
            for s in v["steps"].as_array().unwrap() {
                let (e, a) = (h(s, "entropy_hex"), h(s, "add_hex"));
                match s["use"].as_str().unwrap() {
                    "reSeed" => g.reseed(&e, &a).unwrap(),
                    "generate" if pr => {
                        // SP 800-90A 9.3.1: a prediction-resistance request reseeds with the additional
                        // input, which then is not used again by the generate call.
                        g.reseed(&e, &a).unwrap();
                        g.generate(&[], &mut out).unwrap();
                    }
                    "generate" => g.generate(&a, &mut out).unwrap(),
                    u => panic!("step {u}"),
                }
            }
            assert_eq!(out, h(v, "want_hex"), "tcId {}", v["tcId"]);
            n += 1;
        }
        assert_eq!(n, 60, "ACVP vector count");
    }
}
