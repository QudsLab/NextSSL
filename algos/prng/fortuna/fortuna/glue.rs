//! Adapter: libtomcrypt Fortuna (verbatim C, symbols renamed `nextssl__fortuna__*`; SHA-256 pools, AES-256 generator,
//! counter-based reseed limit) -> nextssl `Prng`. Glue only, no crypto logic. Deterministic: the seed goes through
//! `fortuna_update_seed` (K = SHA-256(K || seed)), then `fortuna_ready` and one `fortuna_read`. Seed 1..=2^20 bytes,
//! output 1..=2^20 bytes per call (Fortuna's limit per request).

use nextssl_core::{Error, Len, Params, Prng, Result, Sizes};

const SEED_MAX: usize = 1 << 20;
const OUT_MAX: usize = 1 << 20;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulong};
    extern "C" {
        #[link_name = "nextssl__fortuna__shim_generate"]
        pub fn generate(seed: *const u8, seedlen: c_ulong, out: *mut u8, outlen: c_ulong) -> c_int;
    }
}

struct Fortuna;

impl Prng for Fortuna {
    fn sizes(&self) -> Sizes {
        Sizes {
            seed: Some(Len::range(1, SEED_MAX)),
            out: Some(Len::range(1, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn generate(&self, seed: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, SEED_MAX).check("seed", seed.len())?;
        Len::range(1, OUT_MAX).check("out", out.len())?;
        // SAFETY: seed and out are valid for their lengths (at most 2^20, fit c_ulong; checked above); the callee keeps
        // no pointer.
        let rc = unsafe {
            ffi::generate(
                seed.as_ptr(),
                seed.len() as core::ffi::c_ulong,
                out.as_mut_ptr(),
                out.len() as core::ffi::c_ulong,
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("fortuna: libtomcrypt refused"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Prng>> {
    Ok(Box::new(Fortuna))
}

#[cfg(test)]
mod kat_vectors {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let g = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 4);
        for v in vectors {
            let (seed, want) = (
                unhex(v["seed_hex"].as_str().unwrap()),
                unhex(v["out_hex"].as_str().unwrap()),
            );
            let mut out = vec![0u8; want.len()];
            g.generate(&seed, &mut out).unwrap();
            assert_eq!(out, want, "{}", v["id"]);
        }
    }

    #[test]
    fn refuses_bad_input() {
        let g = new(&Params::new()).unwrap();
        assert!(g.generate(&[], &mut [0u8; 4]).is_err());
        assert!(g.generate(&[1], &mut []).is_err());
    }
}
