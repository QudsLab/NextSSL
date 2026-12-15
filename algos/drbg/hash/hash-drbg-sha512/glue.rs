//! Adapter: Crypto++ Hash_DRBG (SP 800-90A, SHA-512; verbatim C++, symbols renamed) -> nextssl `Drbg`.
//! Glue only, no crypto logic. Entropy 32..=1024 bytes (Crypto++ takes up to INT_MAX; NIST ACVP uses 320), nonce 16..=64, personalization and additional input 0..=256,
//! request 1..=65536 bytes.

use core::ffi::c_void;
use nextssl_core::{Drbg, Error, Len, Params, Result, Sizes};

const ENTROPY_MIN: usize = 32;
const ENTROPY_MAX: usize = 1024;
const NONCE_MIN: usize = 16;
const NONCE_MAX: usize = 64;
const ADD_MAX: usize = 256;
const MAX_REQUEST: usize = 1 << 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};
    extern "C" {
        #[link_name = "nextssl__hash_drbg_sha512__new"]
        pub fn new(
            e: *const u8,
            elen: usize,
            n: *const u8,
            nlen: usize,
            s: *const u8,
            slen: usize,
        ) -> *mut c_void;
        #[link_name = "nextssl__hash_drbg_sha512__reseed"]
        pub fn reseed(
            d: *mut c_void,
            e: *const u8,
            elen: usize,
            a: *const u8,
            alen: usize,
        ) -> c_int;
        #[link_name = "nextssl__hash_drbg_sha512__generate"]
        pub fn generate(
            d: *mut c_void,
            a: *const u8,
            alen: usize,
            out: *mut u8,
            len: usize,
        ) -> c_int;
        #[link_name = "nextssl__hash_drbg_sha512__free"]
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
        256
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
                "554e8ffdc49ad8f99ae5d5f81af5dafb7f7553d7cb568ea73cc082dd807625c0",
                "f08978de2dc2cdd9c0fd3d84d98b8e8e",
                "3e527ab5812b0c0e982a95789398d9ebf1b9ebd61d0205ed42212d24b837f841",
                "78073e86794b109588f422f9bd047ec0ceabd6786bdfe289b316439c322db259",
                "f26bb1ef30ca8f97c019d079e5c65eaed1a39a52af12e828de0370799a70118b",
                "b09db5a845ec797a4b607ee4d558567035209bd8e5016c78ff1f6b93bf7c34ca",
                "45922fb35ad06a845fc9ca164a42bb5984b43857a9162348f02f51612435b862",
                "1f20839e22553b1e6cd4f63a47c399540f69a3bb3747a02a12acc70085c5ccf47b125a4aeaed2fe531510dc18e5029e2a6cb8f34bada8b47323381f12df68b738cff15c88e8c3148fac3c49f528123c22a83bdf144ef15499344836b375dbbff72d2869662f84d123b16cbaca100121f94a8d5ae9a9edac8d76d5933fd55c9cc5bad3973b5138b96dfdbf59081df686a307242f274ae7f1f7ffe8b3d493898347c63466eaffacb060608e6c8353c68b8cc9d5cdfdbc0414448e611d478508191ed1d75f3bd79ff1e37afc65d49d65cac5bcbd6913751fa9870fc32b3f286e4ed74f25d8b6c4db8ded84ad65ed66daeb11ba2945254ad3c3d25bd12463ca0459d",
            ],
            [
                "0c9fcd06213cb2f63cdf79764b4674fcdf68b0ffaec7218aa2af4e4cb9e66078",
                "431c4d659396addcc16d179f7f57244d",
                "7e54bd87d20a95d7c40c3b1b321526d20667a4acc1aafb5591682cb5c9cd6605",
                "75b84954df3010162c068c12eb6c1d03645cad105cc31769b25ac17cb8335b45",
                "d5749e56fb5ff3f82c732b7a83e0de06850bf05750c855604a414f86b1681403",
                "9a83bb06df4d5389f53f24fff7cd0ccf4fbe46798ece82a8c46b5f8e58326223",
                "4813c4951099dd7fd4773c9b8aa41c3db0939250ba2398ef4b1bd253c161dac6",
                "e17e4beed1654fb2fcc8e8d7c6727dd2e31573c023c8555d2bd828d831e4c98742518766431f2ca473ed4e5012c4500e4cdd1473a2fbb3070c66974d89de351c93e7e68f203d84e673460f7cf43b6c02237c796c86d948809c34cba123e7f78a2e4b9d39a5861a7358285a1d8d4abd42d5492bdf531de74a5f74097fdc297d589c4bc52f3b8fbf56ca480a74aeffdd12e4f6ab83264f528a19bb9132a442ec4f3c76ed9f03aa5e53794cd006d21a429db1a7ecf75bd403701ef2472648ac35eed05840948c11d0eb77395aa3d5d0d3c368e175aac044ead8dd133ff97d211434a58743a40a967700cccab1dac439e06637056eacf2e6c6c54f79d3e56a3d363f",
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
