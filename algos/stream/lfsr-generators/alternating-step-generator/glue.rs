//! Adapter: Alternating step generator (EUROCRYPT 1987) over three LFSRs, the first is the control (verbatim C upstream) -> nextssl `StreamCipher`. Glue only, no crypto logic; the C side keeps no state.
//! Sources and byte order: upstream/ORIGIN.md.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(48);
const NONCE: Len = Len::fixed(0);
const DATA: Len = Len::range(0, 1048576);

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__alternating_step_generator__shim_run"]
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
        _ => Err(Error::Backend(
            "alternating-step-generator: operation failed",
        )),
    }
}

struct Impl;

impl StreamCipher for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        DATA.check("data", data.len())?;
        let input = Zeroizing::new(data.to_vec());
        run(0, key.as_bytes(), nonce, &[], &input, data)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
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

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::fixed(b.len())).unwrap()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 12);
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["nonce_hex"].as_str().unwrap());
            let m = unhex(v["data_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = m.clone();
            c.apply_keystream(&key(&k), &n, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
