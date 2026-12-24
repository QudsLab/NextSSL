//! Adapter: Matyas-Meyer-Oseas hash with DES (HAC algorithm 9.41), 64-bit digest (line-by-line C port of the C source) -> nextssl `Hash`. Glue only, no crypto logic; the C side keeps no state.
//! Sources and byte order: upstream/ORIGIN.md.

use nextssl_core::{Error, Hash, Len, Params, Result};

const OUT: Len = Len::fixed(8);
const DATA: Len = Len::range(0, 16777216);

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__matyas_meyer_oseas__shim_run"]
        pub fn run(
            op: c_int,
            k: *const u8,
            kl: usize,
            n: *const u8,
            nl: usize,
            a: *const u8,
            al: usize,
            input: *const u8,
            il: usize,
            out: *mut u8,
            ol: usize,
        ) -> c_int;
    }
}

/// One stateless C call: op 0 = forward, 1 = inverse. The callers have checked every length.
fn run(op: u8, key: &[u8], nonce: &[u8], aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    // SAFETY: every pointer is valid for the length passed with it, the C side reads the inputs and writes only
    // out.len() bytes of out (never aliased, it is a unique borrow), and keeps no pointer.
    #[allow(unsafe_code)]
    let rc = unsafe {
        ffi::run(
            op.into(),
            key.as_ptr(),
            key.len(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    };
    match rc {
        0 => Ok(()),
        1 => Err(Error::AuthenticationFailed),
        _ => Err(Error::Backend("matyas-meyer-oseas: operation failed")),
    }
}

struct Impl;

impl Hash for Impl {
    fn output_len(&self) -> usize {
        OUT.min()
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        DATA.check("data", data.len())?;
        if out.len() != OUT.min() {
            return Err(Error::BadOutputLen {
                expected: OUT.min(),
                got: out.len(),
            });
        }
        run(0, &[], &[], &[], data, out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(Impl))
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
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 12);
        for v in vectors {
            let m = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.digest(&m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
