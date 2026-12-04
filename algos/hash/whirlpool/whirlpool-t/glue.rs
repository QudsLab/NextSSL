//! Adapter: sphlib whirlpool1 (whirlpool-t, verbatim C, symbols renamed `nextssl__whirlpool_t__*`) -> nextssl `Hash`.
//! Generated wiring, no crypto logic. One-shot digest through shim.c; 64-byte output, any message length.

use nextssl_core::{Error, Hash, Params, Result};

const OUT_LEN: usize = 64;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__whirlpool_t__ns_hash"]
        pub fn hash(input: *const u8, len: usize, out: *mut u8) -> c_int;
    }
}

struct H;

impl Hash for H {
    fn output_len(&self) -> usize {
        OUT_LEN
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != OUT_LEN {
            return Err(Error::InvalidLength {
                what: "out",
                got: out.len(),
                min: OUT_LEN,
                max: OUT_LEN,
            });
        }
        // SAFETY: out is valid for OUT_LEN (64) bytes, the digest size (checked above); data is valid for data.len() bytes.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::hash(data.as_ptr(), data.len(), out.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("hash failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(H))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as J;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex length");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn published_vectors() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("kat/kat.json");
        let doc: J = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(doc["algorithm"], "whirlpool-t");
        let h = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let msg = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut out = vec![0u8; OUT_LEN];
            h.digest(&msg, &mut out).unwrap();
            assert_eq!(out, want, "{}", v["id"]);
            n += 1;
        }
        assert_eq!(n, 3);
    }

    #[test]
    fn output_length_is_checked() {
        let h = new(&Params::new()).unwrap();
        assert_eq!(h.output_len(), OUT_LEN);
        assert!(h.digest(b"abc", &mut [0u8; OUT_LEN + 1]).is_err());
        assert!(h.digest(b"abc", &mut [0u8; OUT_LEN - 1]).is_err());
    }
}
