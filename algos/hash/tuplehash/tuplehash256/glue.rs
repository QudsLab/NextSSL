//! Adapter: tiny-keccak `TupleHash` (v256, NIST SP 800-185) -> nextssl `Hash`.
//!
//! The one-shot `Hash` input is a single byte string, so the tuple structure comes from params:
//! `lens` (4-byte big-endian item lengths; the message is split accordingly and the lengths must add up
//! to the message length exactly, otherwise `InvalidInput`) or, when `lens` is absent, the whole message
//! is a one-element tuple. `custom` is the customization string S. `out_len` (default 64) is part of the
//! hash input (SP 800-185), so outputs of different lengths are unrelated. Upstream is safe Rust.

use nextssl_core::{Error, Hash, Params, Result};
use tiny_keccak::{Hasher, TupleHash};

const DEFAULT_OUT: usize = 64;
const MAX_OUT: usize = 65536;
const MAX_CUSTOM: usize = 65536;
const MAX_LENS: usize = 65536;

struct Impl {
    out_len: usize,
    custom: Vec<u8>,
    /// None: the whole message is one item.
    lens: Option<Vec<usize>>,
}

impl Hash for Impl {
    fn output_len(&self) -> usize {
        self.out_len
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != self.out_len {
            return Err(Error::BadOutputLen {
                expected: self.out_len,
                got: out.len(),
            });
        }
        let mut h = TupleHash::v256(&self.custom);
        match &self.lens {
            None => h.update(data),
            Some(lens) => {
                let mut total = 0usize;
                for l in lens {
                    total = total
                        .checked_add(*l)
                        .ok_or(Error::InvalidInput("tuplehash: item lengths overflow"))?;
                }
                if total != data.len() {
                    return Err(Error::InvalidInput(
                        "tuplehash: item lengths do not add up to the message length",
                    ));
                }
                let mut rest = data;
                for l in lens {
                    let (item, tail) = rest.split_at(*l);
                    h.update(item);
                    rest = tail;
                }
            }
        }
        h.finalize(out);
        Ok(())
    }
}

/// Registry constructor. Optional parameters `out_len`, `custom`, `lens`.
pub fn new(params: &Params) -> Result<Box<dyn Hash>> {
    let n = params.opt_u64("out_len")?.unwrap_or(DEFAULT_OUT as u64);
    if n == 0 || n > MAX_OUT as u64 {
        return Err(Error::ParamOutOfRange("out_len"));
    }
    let custom = params.opt_bytes("custom")?.unwrap_or(&[]);
    nextssl_core::check_len("custom", custom.len(), 0, MAX_CUSTOM)?;
    let lens = match params.opt_bytes("lens")? {
        None => None,
        Some(raw) => {
            nextssl_core::check_len("lens", raw.len(), 0, MAX_LENS)?;
            if raw.len() % 4 != 0 {
                return Err(Error::ParamOutOfRange("lens"));
            }
            Some(
                raw.chunks_exact(4)
                    .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as usize)
                    .collect(),
            )
        }
    };
    Ok(Box::new(Impl {
        out_len: n as usize,
        custom: custom.to_vec(),
        lens,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Value;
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
    fn kats() {
        let doc = load("tuplehash256.json");
        assert_eq!(doc["algorithm"], "tuplehash256");
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let p = &v["params"];
            let mut params = Params::new()
                .with("out_len", Value::U64(p["out_len"].as_u64().unwrap()))
                .with("lens", Value::Bytes(unhex(p["lens_hex"].as_str().unwrap())));
            if let Some(c) = p.get("custom_hex").and_then(J::as_str) {
                params = params.with("custom", Value::Bytes(unhex(c)));
            }
            let h = new(&params).unwrap();
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut got = vec![0u8; want.len()];
            h.digest(&unhex(v["msg_hex"].as_str().unwrap()), &mut got)
                .unwrap();
            assert_eq!(got, want, "{id}");
            n += 1;
        }
        assert_eq!(n, 3);
    }

    #[test]
    fn tuple_boundaries_matter() {
        let mk =
            |lens: &[u8]| new(&Params::new().with("lens", Value::Bytes(lens.to_vec()))).unwrap();
        let (a, b) = (mk(&[0, 0, 0, 1, 0, 0, 0, 3]), mk(&[0, 0, 0, 2, 0, 0, 0, 2]));
        let (mut oa, mut ob) = (vec![0u8; DEFAULT_OUT], vec![0u8; DEFAULT_OUT]);
        a.digest(b"abcd", &mut oa).unwrap();
        b.digest(b"abcd", &mut ob).unwrap();
        assert_ne!(oa, ob);
    }

    #[test]
    fn bad_lens_are_refused() {
        let mk = |lens: &[u8]| new(&Params::new().with("lens", Value::Bytes(lens.to_vec())));
        assert!(matches!(mk(&[0, 0, 1]), Err(Error::ParamOutOfRange(_))));
        let h = mk(&[0, 0, 0, 5]).unwrap();
        let mut out = vec![0u8; DEFAULT_OUT];
        assert!(matches!(
            h.digest(b"abcd", &mut out),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            h.digest(b"abcdef", &mut out),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn out_len_is_validated_and_part_of_the_input() {
        for bad in [0u64, MAX_OUT as u64 + 1] {
            let p = Params::new().with("out_len", Value::U64(bad));
            assert!(matches!(new(&p), Err(Error::ParamOutOfRange(_))));
        }
        let h = new(&Params::new()).unwrap();
        let mut short = vec![0u8; DEFAULT_OUT - 1];
        assert!(matches!(
            h.digest(b"abc", &mut short),
            Err(Error::BadOutputLen { .. })
        ));
        let h2 = new(&Params::new().with("out_len", Value::U64(DEFAULT_OUT as u64 + 8))).unwrap();
        let (mut a, mut b) = (vec![0u8; DEFAULT_OUT], vec![0u8; DEFAULT_OUT + 8]);
        h.digest(b"abc", &mut a).unwrap();
        h2.digest(b"abc", &mut b).unwrap();
        assert_ne!(a[..], b[..DEFAULT_OUT]);
    }
}
