//! Adapter: `damm` crate (Damm algorithm check digit (H. M. Damm 2004)) -> nextssl `Checksum`.
//!
//! NON-CRYPTOGRAPHIC error-detecting check digit; reachable through the root API only. Input: the payload digits as
//! ASCII (ASCII 0-9), 1..=37 bytes, WITHOUT the check digit. Output: exactly 1 byte, the ASCII check digit.
//! Anything else is an error (never skipped, never truncated), so the upstream panics are unreachable.

use nextssl_core::{Checksum, Error, Len, Params, Result, Sizes};

const OUT: usize = 1;

fn check_input(data: &[u8]) -> Result<()> {
    Len::range(1, 37).check("data", data.len())?;
    if !data.iter().all(|&c| c.is_ascii_digit()) {
        return Err(Error::InvalidInput("damm input must be ASCII digits 0-9"));
    }
    Ok(())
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
        let n: u128 = core::str::from_utf8(data)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(Error::InvalidInput("damm: bad digits"))?;
        out[0] = b'0' + (damm::id(n) % 10) as u8;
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
        assert_eq!(doc["algorithm"], "damm");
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
    fn rejects_bad_input() {
        let c = new(&Params::new()).unwrap();
        let mut out = [0xAAu8; 1];
        for bad in [&b""[..], b"12 3", b"12a", b"1\x002"] {
            assert!(c.checksum(bad, &mut out).is_err(), "{bad:?}");
            assert_eq!(out[0], 0xAA);
        }
    }
}
