//! Adapter: RFC 9380 edwards448_XOF:SHAKE256_ELL2_RO_ / _NU_ (`ed448-goldilocks` 0.14.0-pre.15, RustCrypto/elliptic-curves@a6b046ff525892341349053d5fb319836775144b) -> nextssl `HashToCurve`.
//! Output: RFC 8032 compressed Edwards448 point (57 bytes: y little-endian, top bit of the last byte = parity of x). The domain separation tag must be 1..=255 bytes;
//! an empty or longer tag is an error (never hashed down, never defaulted), so the upstream panic is unreachable.

use ed448_goldilocks::hash2curve::GroupDigest;
use ed448_goldilocks::Ed448;
use nextssl_core::{Error, HashToCurve, Len, Params, Result, Sizes};

const OUT: usize = 57;
const DST: Len = Len::range(1, 255);

struct Impl;

fn encode(p: &ed448_goldilocks::EdwardsPoint) -> Vec<u8> {
    p.to_affine().compress().to_bytes().to_vec()
}

impl HashToCurve for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, msg: &[u8], dst: &[u8]) -> Result<Vec<u8>> {
        DST.check("dst", dst.len())?;
        let p = <Ed448 as GroupDigest>::hash_from_bytes(&[msg], &[dst])
            .map_err(|_| Error::Backend("hash_to_curve"))?;
        Ok(encode(&p))
    }

    fn encode(&self, msg: &[u8], dst: &[u8]) -> Result<Vec<u8>> {
        DST.check("dst", dst.len())?;
        let p = <Ed448 as GroupDigest>::encode_from_bytes(&[msg], &[dst])
            .map_err(|_| Error::Backend("encode_to_curve"))?;
        Ok(encode(&p))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn HashToCurve>> {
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
    fn known_answers() {
        let h = new(&Params::new()).unwrap();
        let doc = load("h2c-edwards448-shake256-ell2.json");
        assert_eq!(doc["algorithm"], "h2c-edwards448-shake256-ell2");
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let msg = unhex(v["msg_hex"].as_str().unwrap());
            let dst = unhex(v["dst_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let got = match v["op"].as_str().unwrap() {
                "hash" => h.hash(&msg, &dst).unwrap(),
                "encode" => h.encode(&msg, &dst).unwrap(),
                other => panic!("unknown op {other}"),
            };
            assert_eq!(got, want, "{}", v["id"]);
            n += 1;
        }
        assert!(n >= 10, "too few KATs ran: {n}");
    }

    #[test]
    fn rejects_bad_dst() {
        let h = new(&Params::new()).unwrap();
        assert!(h.hash(b"abc", b"").is_err());
        assert!(h.encode(b"abc", b"").is_err());
        let long = [b'x'; 256];
        assert!(h.hash(b"abc", &long).is_err());
        assert!(h.encode(b"abc", &long).is_err());
        assert!(h.hash(b"abc", &long[..255]).is_ok());
    }
}
