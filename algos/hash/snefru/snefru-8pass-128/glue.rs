//! Adapter: Snefru 2.5a (8 passes, 128-bit output; Ralph C. Merkle, Xerox, COAST archive snefru.c, verbatim C, symbols renamed `nextssl__snefru_8pass_128__*`) -> nextssl `Hash`.
//! Glue only, no crypto logic. One-shot digest of 16 bytes; the chunk loop is in shim.c.

use nextssl_core::{Error, Hash, Params, Result};

const OUT_LEN: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    extern "C" {
        #[link_name = "nextssl__snefru_8pass_128__shim_hash"]
        pub fn hash(data: *const u8, len: usize, out: *mut u8) -> core::ffi::c_int;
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
        // The upstream keeps a 64-bit bit counter and aborts on overflow: refuse inputs whose bit length does not fit.
        if (data.len() as u64).checked_mul(8).is_none() {
            return Err(Error::InvalidInput(
                "message too long: bit length does not fit 64 bits",
            ));
        }
        // SAFETY: data is valid for data.len() bytes and only read; out is valid for OUT_LEN bytes (checked above), the
        // number the shim writes; the callee keeps no pointer.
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

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    // Header test cases of snefru.c: the input is the text plus a newline.
    #[test]
    fn header_vectors() {
        let h = new(&Params::new()).unwrap();
        for (m, want) in [
            ("0a", "d9fcb3171c097fbba8c8f12aa0906bad"),
            ("310a", "44ec420ce99c1f62feb66c53c24ae453"),
            ("31320a", "7182051aa852ef6fba4b6c9c9b79b317"),
            ("3132330a", "bc3a50af82bf56d6a64732bc7b050a93"),
            ("313233340a", "c5b8a04985a8eadfb4331a8988752b77"),
            ("31323334350a", "d559a2b62f6f44111324f85208723707"),
            ("3132333435360a", "6cfb5e8f1da02bd167b01e4816686c30"),
            ("313233343536370a", "29aa48325f275a8a7a01ba1543c54ba5"),
            ("31323334353637380a", "be862a6b68b7df887ebe00319cbc4a47"),
            ("3132333435363738390a", "6103721ccd8ad565d68e90b0f8906163"),
        ] {
            let mut out = vec![0u8; OUT_LEN];
            h.digest(&unhex(m), &mut out).unwrap();
            assert_eq!(out, unhex(want));
        }
    }
}
