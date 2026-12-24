//! Adapter: TETRA TAA1 authentication: TA11 then TA12, output XRES1 (4 bytes) and DCK1 (10 bytes) (verbatim C upstream) -> nextssl `Kdf`. Glue only, no crypto logic; the C side keeps no state.
//! Sources and byte order: upstream/ORIGIN.md.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::fixed(16);
const NONCE: Len = Len::fixed(10);
const AAD: Len = Len::fixed(10);
const OUT: Len = Len::fixed(14);

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__tetra_taa1__shim_run"]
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
        _ => Err(Error::Backend("tetra-taa1: operation failed")),
    }
}

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            salt: Some(NONCE),
            info: Some(AAD),
            out: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        KEY.check("key", ikm.len())?;
        NONCE.check("salt", salt.len())?;
        AAD.check("info", info.len())?;
        OUT.check("out", out.len())?;
        run(0, ikm.as_bytes(), salt, info, &[], out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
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
            let n = unhex(v["salt_hex"].as_str().unwrap());
            let a = unhex(v["info_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.derive(&key(&k), &n, &a, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
