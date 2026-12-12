//! Adapter: `luhn` crate (Luhn mod-10 check digit (ISO/IEC 7812-1 annex B)) -> nextssl `Checksum`.
//!
//! NON-CRYPTOGRAPHIC error-detecting check digit; reachable through the root API only. Input: the payload digits as
//! ASCII (ASCII 0-9 or A-Z, as the crate allows for ISIN-style input), WITHOUT the check digit, at most
//! MAX_DIGITS digits after letters are expanded (a letter A-Z is two digits, 10-35). Output: exactly 1 byte, the
//! ASCII check digit. Anything else is an error (never skipped, never truncated), so the upstream panics are
//! unreachable.
//!
//! Why MAX_DIGITS: the crate (1.0.2) adds the digits as `u8` (`.sum::<u8>()`, then `even + odd`). Every digit
//! adds at most 9, so 28 digits (252) never overflow; more can (a debug build panics, a release build wraps and
//! returns a wrong check digit). Longer input is refused with an explicit length error.

use nextssl_core::{Checksum, Error, Len, Params, Result, Sizes};

const OUT: usize = 1;
/// Largest digit count whose digit sum fits the crate's `u8` arithmetic: 28 x 9 = 252 <= 255.
const MAX_DIGITS: usize = 28;

fn check_input(data: &[u8]) -> Result<()> {
    Len::range(1, 4096).check("data", data.len())?;
    if !data
        .iter()
        .all(|&c| c.is_ascii_digit() || c.is_ascii_uppercase())
    {
        return Err(Error::InvalidInput("luhn input must be 0-9 or A-Z"));
    }
    let digits = data
        .iter()
        .map(|c| if c.is_ascii_digit() { 1 } else { 2 })
        .sum::<usize>();
    Len::range(1, MAX_DIGITS).check("luhn digits (a letter counts two)", digits)
}

struct Impl;

impl Checksum for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    fn checksum(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(OUT).check("out", out.len())?;
        check_input(data)?;
        out[0] = luhn::checksum(data);
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Checksum>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as J;
    use std::path::PathBuf;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex length");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn load(name: &str) -> J {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    #[test]
    fn sizes_match_metadata() {
        assert_eq!(
            new(&Params::new()).unwrap().sizes().out,
            Some(Len::fixed(1))
        );
    }

    #[test]
    fn known_answers() {
        let c = new(&Params::new()).unwrap();
        let doc = load("vectors.json");
        assert_eq!(doc["algorithm"], "luhn");
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let data = unhex(v["data_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut got = vec![0u8; want.len()];
            c.checksum(&data, &mut got).unwrap();
            assert_eq!(got, want, "{}", v["id"]);
            n += 1;
        }
        assert!(n >= 3);
    }

    #[test]
    fn rejects_bad_output_length() {
        let c = new(&Params::new()).unwrap();
        for bad in [0usize, 2, 4, 64] {
            let mut out = vec![0xAAu8; bad];
            assert!(matches!(
                c.checksum(b"123", &mut out),
                Err(Error::InvalidLength { .. })
            ));
            assert!(out.iter().all(|&b| b == 0xAA));
        }
    }

    #[test]
    fn longest_input_is_accepted() {
        let c = new(&Params::new()).unwrap();
        let mut out = [0u8; 1];
        for ok in [&[b'9'; MAX_DIGITS][..], &[b'Z'; MAX_DIGITS / 2][..]] {
            c.checksum(ok, &mut out).unwrap();
            assert!(out[0].is_ascii_digit());
        }
    }

    #[test]
    fn rejects_bad_input() {
        let c = new(&Params::new()).unwrap();
        let mut out = [0xAAu8; 1];
        for bad in [&b""[..], b"12 3", b"12a", b"1\x002"] {
            assert!(c.checksum(bad, &mut out).is_err(), "{bad:?}");
            assert_eq!(out[0], 0xAA);
        }
        // 29 digits, and 15 letters (30 digits), would overflow the crate's u8 sum.
        for bad in [&[b'9'; 29][..], &[b'Z'; 15][..]] {
            assert!(c.checksum(bad, &mut out).is_err(), "{bad:?}");
            assert_eq!(out[0], 0xAA);
        }
    }
}
