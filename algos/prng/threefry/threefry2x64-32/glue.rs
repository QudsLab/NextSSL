//! Adapter: threefry2x64-32 = Random123 `threefry2x64_R(32, ctr, key)` (D. E. Shaw Research, verbatim header-only C, symbols
//! renamed `nextssl__threefry2x64_32__*`) -> nextssl `Prng`. Wiring only, no crypto logic.
//! NOT A CRYPTOGRAPHIC GENERATOR: a counter-based generator for simulations (kind prng is root only).
//! One call computes one block: seed = the 2 counter words then the 2 key words (32 bytes), out = the 2
//! output words (16 bytes); every word is 64-bit little-endian (our byte form; Random123 itself works on words).

use nextssl_core::{Error, Len, Params, Prng, Result, Sizes};

const SEED_LEN: usize = 32;
const OUT_LEN: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        /// `int ns_block(const unsigned char *seed, unsigned char *out)` (shim.c); always 0.
        #[link_name = "nextssl__threefry2x64_32__ns_block"]
        pub fn block(seed: *const u8, out: *mut u8) -> c_int;
    }
}

struct G;

impl Prng for G {
    fn sizes(&self) -> Sizes {
        Sizes {
            seed: Some(Len::fixed(SEED_LEN)),
            out: Some(Len::fixed(OUT_LEN)),
            ..Sizes::NONE
        }
    }

    fn generate(&self, seed: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(SEED_LEN).check("seed", seed.len())?;
        Len::fixed(OUT_LEN).check("out", out.len())?;
        // SAFETY: seed is exactly SEED_LEN bytes and out exactly OUT_LEN bytes (checked above), which is all the
        // callee reads and writes; it keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::block(seed.as_ptr(), out.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("generator failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Prng>> {
    Ok(Box::new(G))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn lengths_checked() {
        let g = new(&Params::new()).unwrap();
        assert!(g
            .generate(&[0u8; SEED_LEN - 1], &mut [0u8; OUT_LEN])
            .is_err());
        assert!(g
            .generate(&[0u8; SEED_LEN + 1], &mut [0u8; OUT_LEN])
            .is_err());
        assert!(g
            .generate(&[0u8; SEED_LEN], &mut [0u8; OUT_LEN + 1])
            .is_err());
        assert!(g
            .generate(&[0u8; SEED_LEN], &mut [0u8; OUT_LEN - 1])
            .is_err());
    }

    #[test]
    fn kat_vectors() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("kat.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let g = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let mut out = vec![0u8; OUT_LEN];
            g.generate(&unhex(v["seed_hex"].as_str().unwrap()), &mut out)
                .unwrap();
            assert_eq!(out, unhex(v["out_hex"].as_str().unwrap()), "{}", v["id"]);
            n += 1;
        }
        assert!(n >= 3, "too few vectors ran: {n}");
    }
}
