//! Adapter: Snefru 2.5a (8 passes, 256-bit output; Ralph C. Merkle, Xerox, COAST archive snefru.c, verbatim C, symbols renamed `nextssl__snefru_8pass_256__*`) -> nextssl `Hash`.
//! Glue only, no crypto logic. One-shot digest of 32 bytes; the chunk loop is in shim.c.

use nextssl_core::{Error, Hash, Params, Result};

const OUT_LEN: usize = 32;

mod ffi {
    #![allow(unsafe_code)]
    extern "C" {
        #[link_name = "nextssl__snefru_8pass_256__shim_hash"]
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
            (
                "0a",
                "2e02687f0d45d5b9b50cb68c3f33e6843d618a1aca2d06893d3eb4e3026b5732",
            ),
            (
                "310a",
                "bfea4a05a2a2ef15c736d114598a20b9d9bd4d66b661e6b05ecf6a7737bdc58c",
            ),
            (
                "31320a",
                "ac677d69761ade3f189c7aef106d5fe7392d324e19cc76d5db4a2c05f2cc2cc5",
            ),
            (
                "3132330a",
                "061c76aa1db4a22c0e42945e26c48499b5400162e08c640be05d3c007c44793d",
            ),
            (
                "313233340a",
                "1e87fe1d9c927e9e24be85e3cc73359873541640a6261793ce5a974953113f5e",
            ),
            (
                "31323334350a",
                "1b59927d85a9349a87796620fe2ff401a06a7ba48794498ebab978efc3a68912",
            ),
            (
                "3132333435360a",
                "28e9d9bc35032b68faeda88101ecb2524317e9da111b0e3e7094107212d9cf72",
            ),
            (
                "313233343536370a",
                "f7fff4ee74fd1b8d6b3267f84e47e007f029d13b8af7e37e34d13b469b8f248f",
            ),
            (
                "31323334353637380a",
                "ee7d64b0102b2205e98926613b200185559d08be6ad787da717c968744e11af3",
            ),
            (
                "3132333435363738390a",
                "4ca72639e40e9ab9c0c3f523c4449b3911632d374c124d7702192ec2e4e0b7a3",
            ),
        ] {
            let mut out = vec![0u8; OUT_LEN];
            h.digest(&unhex(m), &mut out).unwrap();
            assert_eq!(out, unhex(want));
        }
    }
}
