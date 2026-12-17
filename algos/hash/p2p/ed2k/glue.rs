//! Adapter: ed2k = librhash `rhash_ed2k_init/update/final` (RHash, verbatim C, symbols renamed `nextssl__ed2k__*`) -> nextssl
//! `Hash`. Wiring only, no crypto logic. ED2K (eDonkey2000/eMule file hash: MD4 over 9728000-byte chunks, then MD4 of the chunk hashes; eMule variant).

use nextssl_core::{Error, Hash, Params, Result};

const OUT_LEN: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        /// `int ns_hash(const unsigned char *data, size_t len, unsigned char *out)` (shim.c); 0 = ok.
        #[link_name = "nextssl__ed2k__ns_hash"]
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
        // SAFETY: out is valid for OUT_LEN bytes (checked above); data for data.len() bytes; the callee keeps
        // no pointer to either.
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

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn deterministic_and_length_checked() {
        let h = new(&Params::new()).unwrap();
        let mut a = vec![0u8; OUT_LEN];
        let mut b = vec![0u8; OUT_LEN];
        h.digest(b"abc", &mut a).unwrap();
        h.digest(b"abc", &mut b).unwrap();
        assert_eq!(a, b);
        let mut c = vec![0u8; OUT_LEN];
        h.digest(b"abd", &mut c).unwrap();
        assert_ne!(a, c);
        assert!(h.digest(b"abc", &mut [0u8; OUT_LEN + 1]).is_err());
        assert!(h.digest(b"abc", &mut [0u8; OUT_LEN - 1]).is_err());
    }

    fn replay(file: &str, min: usize) {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join(file);
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let h = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let msg = match v["msg_hex"].as_str() {
                Some(m) => unhex(m),
                None => {
                    vec![v["byte"].as_u64().unwrap() as u8; v["len"].as_u64().unwrap() as usize]
                }
            };
            let mut out = vec![0u8; OUT_LEN];
            h.digest(&msg, &mut out).unwrap();
            assert_eq!(out, unhex(v["out_hex"].as_str().unwrap()), "{}", v["id"]);
            n += 1;
        }
        assert!(n >= min, "too few vectors ran: {n}");
    }

    #[test]
    fn kat_short() {
        replay("kat.json", 8);
    }

    #[test]
    fn kat_long() {
        replay("rhash-long.json", 4);
    }
}
