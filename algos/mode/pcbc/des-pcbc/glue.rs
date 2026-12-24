//! Adapter: DES in PCBC mode (OpenSSL `DES_pcbc_encrypt`, verbatim C over the DES of nextssl-ossl-min, symbols
//! renamed `nextssl__des_pcbc__*`) -> nextssl `BlockMode`. Glue only, no crypto logic. Propagating CBC of Kerberos v4:
//! key 8 bytes (parity bits ignored), IV 8 bytes, data a non-zero multiple of 8 bytes. DES: broken, root API only.

extern crate nextssl_ossl_min as _;
use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const BLOCK: usize = 8;
/// `DES_pcbc_encrypt` takes a `long` length
const DATA_MAX: usize = 1 << 30;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_long};
    extern "C" {
        #[link_name = "nextssl__des_pcbc__shim_crypt"]
        pub fn crypt(
            enc: c_int,
            key: *const u8,
            iv: *const u8,
            input: *const u8,
            out: *mut u8,
            len: c_long,
        ) -> c_int;
    }
}

struct Mode;

impl Mode {
    #[allow(unsafe_code)]
    fn run(
        &self,
        enc: bool,
        key: &SymmetricKey,
        iv: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        Len::fixed(BLOCK).check("key", key.len())?;
        Len::fixed(BLOCK).check("iv", iv.len())?;
        Len::range(BLOCK, DATA_MAX).check("data", data.len())?;
        if data.len() % BLOCK != 0 {
            return Err(Error::InvalidInput(
                "des-pcbc: data must be whole 8-byte blocks",
            ));
        }
        // SAFETY: key and iv are 8 bytes, data and out data.len() bytes (< 2^30, a multiple of 8; checked above);
        // the callee keeps no pointer.
        let rc = unsafe {
            ffi::crypt(
                i32::from(enc),
                key.as_bytes().as_ptr(),
                iv.as_ptr(),
                data.as_ptr(),
                out.as_mut_ptr(),
                data.len() as core::ffi::c_long,
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("des-pcbc failed"));
        }
        Ok(())
    }
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(BLOCK)),
            nonce: Some(Len::fixed(BLOCK)),
            block: Some(Len::fixed(BLOCK)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; pt.len()];
        self.run(true, key, nonce, pt, &mut out)?;
        Ok(out)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(vec![0u8; ct.len()]);
        self.run(false, key, nonce, ct, &mut out)?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode))
}

#[cfg(test)]
mod kat_vectors {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let m = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 3);
        for v in vectors {
            let key =
                SymmetricKey::from_bytes(&unhex(v["key_hex"].as_str().unwrap()), Len::fixed(8))
                    .unwrap();
            let (iv, pt, ct) = (
                unhex(v["nonce_hex"].as_str().unwrap()),
                unhex(v["pt_hex"].as_str().unwrap()),
                unhex(v["ct_hex"].as_str().unwrap()),
            );
            assert_eq!(m.encrypt(&key, &iv, &pt).unwrap(), ct, "{}", v["id"]);
            assert_eq!(
                &m.decrypt(&key, &iv, &ct).unwrap()[..],
                &pt[..],
                "{}",
                v["id"]
            );
        }
    }

    #[test]
    fn refuses_bad_input() {
        let m = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; 8], Len::fixed(8)).unwrap();
        assert!(m.encrypt(&key, &[0; 8], &[0; 12]).is_err());
        assert!(m.encrypt(&key, &[0; 8], &[]).is_err());
        assert!(m.encrypt(&key, &[0; 7], &[0; 8]).is_err());
    }
}
