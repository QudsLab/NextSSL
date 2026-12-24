//! Adapter: threefry4x64-72 = Random123 `threefry4x64_R(72, ctr, key)` (D. E. Shaw Research, verbatim header-only C, symbols
//! renamed `nextssl__threefry4x64_72__*`) -> nextssl `Prng`. Wiring only, no crypto logic.
//! NOT A CRYPTOGRAPHIC GENERATOR: a counter-based generator for simulations (kind prng is root only).
//! seed = the 4 counter words then the 4 key words (64 bytes). Output: blocks of 32 bytes, block j =
//! `threefry4x64_R(72, ctr + j, key)` (the counter-mode use the Random123 paper describes), the last block cut to the
//! requested length, so a shorter request is a prefix of a longer one. Every word is 64-bit little-endian (our
//! byte form; Random123 itself works on words). Block 0 is the upstream's KAT.

use nextssl_core::{Error, Len, Params, Prng, Result, Sizes};

const SEED_LEN: usize = 64;
/// One output block (used by the tests; the API takes any length).
#[cfg(test)]
const OUT_LEN: usize = 32;
/// Output limit (2^28 bytes, as the other prng crates); far below a counter wrap.
const MAX_OUT: usize = 1 << 28;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        /// `int ns_gen(const unsigned char *seed, unsigned char *out, size_t out_len)` (shim.c); always 0.
        #[link_name = "nextssl__threefry4x64_72__ns_gen"]
        pub fn gen(seed: *const u8, out: *mut u8, out_len: usize) -> c_int;
    }
}

struct G;

impl Prng for G {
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
        // SAFETY: seed is exactly SEED_LEN bytes (checked above) and out is out.len() bytes, which is all the callee
        // reads and writes; it keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::gen(seed.as_ptr(), out.as_mut_ptr(), out.len()) };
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
        assert!(g.generate(&[0u8; SEED_LEN], &mut []).is_err());
    }

    #[test]
    fn counter_mode_blocks() {
        // block 1 = block 0 computed from counter + 1 (word 0 lowest), and shorter output is a prefix
        let g = new(&Params::new()).unwrap();
        let seed = [0xA5u8; SEED_LEN];
        let mut two = [0u8; 2 * OUT_LEN];
        g.generate(&seed, &mut two).unwrap();
        let mut next = seed;
        next[0] = next[0].wrapping_add(1);
        let mut one = [0u8; OUT_LEN];
        g.generate(&next, &mut one).unwrap();
        assert_eq!(&two[OUT_LEN..], &one[..]);
        let mut part = [0u8; OUT_LEN + 3];
        g.generate(&seed, &mut part).unwrap();
        assert_eq!(&part[..], &two[..OUT_LEN + 3]);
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
