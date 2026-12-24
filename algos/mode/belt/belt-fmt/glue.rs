//! Adapter: belt-fmt format-preserving encryption (STB 34.101.31-2020) (verbatim C upstream) -> nextssl `BlockMode`. Glue only, no crypto logic; the C side keeps no state.
//! Sources and byte order: upstream/ORIGIN.md.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::fixed(16);
const BLOCK: usize = 1;
const DATA: Len = Len::range(2, 600);

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__belt_fmt__shim_run"]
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
        _ => Err(Error::Backend("belt-fmt: operation failed")),
    }
}

fn check(key: &SymmetricKey, nonce: &[u8], len: usize) -> Result<()> {
    KEY.check("key", key.len())?;
    NONCE.check("nonce", nonce.len())?;
    DATA.check("data", len)
}

struct Impl {
    radix: u32,
}

impl BlockMode for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            block: Some(Len::fixed(BLOCK)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        check(key, nonce, pt.len())?;
        let mut out = vec![0u8; pt.len()];
        run(
            0,
            key.as_bytes(),
            nonce,
            &self.radix.to_le_bytes(),
            pt,
            &mut out,
        )?;
        Ok(out)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check(key, nonce, ct.len())?;
        let mut out = Zeroizing::new(vec![0u8; ct.len()]);
        run(
            1,
            key.as_bytes(),
            nonce,
            &self.radix.to_le_bytes(),
            ct,
            &mut out,
        )?;
        Ok(out)
    }
}

/// Registry constructor. Parameter `radix`: 2 to 256, default 10.
pub fn new(params: &Params) -> Result<Box<dyn BlockMode>> {
    let radix = params.opt_u64("radix")?.unwrap_or(10);
    if !(2..=256).contains(&radix) {
        return Err(Error::ParamOutOfRange("radix"));
    }
    Ok(Box::new(Impl {
        radix: radix as u32,
    }))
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
        let vectors = doc["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 2);
        for v in vectors {
            let radix = v["params"]["radix"].as_u64().unwrap_or(10);
            let c = new(&Params::new().with("radix", nextssl_core::Value::U64(radix))).unwrap();
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["nonce_hex"].as_str().unwrap());
            let m = unhex(v["pt_hex"].as_str().unwrap());
            let want = unhex(v["ct_hex"].as_str().unwrap());
            let g = c.encrypt(&key(&k), &n, &m).unwrap();
            assert_eq!(
                &c.decrypt(&key(&k), &n, &want).unwrap()[..],
                &m[..],
                "{} decrypt",
                v["id"]
            );
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
