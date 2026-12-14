//! Adapter: wolfCrypt `wc_Tls13_HKDF_Expand_Label` (RFC 8446 section 7.1; verbatim C, symbols renamed `nextssl__hkdf_expand_label__*`) ->
//! nextssl `Kdf`. Glue only, no crypto logic. Key = the secret (PRK, at least 32 bytes), salt = the label without the
//! "tls13 " prefix, info = the context. Enum parameter `hash` ("sha256" default, "sha384", "sha512").

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const IKM_MIN: usize = 32;
const IKM_MAX: usize = 1024;
const SALT_MIN: usize = 1;
const SALT_MAX: usize = 64;
const INFO_MIN: usize = 0;
const INFO_MAX: usize = 64;
const OUT_MAX: usize = 1024;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__hkdf_expand_label__shim_derive"]
        pub fn derive(
            sel: c_int,
            sel2: c_int,
            out: *mut u8,
            outlen: usize,
            ikm: *const u8,
            ikmlen: usize,
            salt: *const u8,
            saltlen: usize,
            info: *const u8,
            infolen: usize,
        ) -> c_int;
    }
}

struct Impl {
    hash: i32,
    second: i32,
}

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(IKM_MIN, IKM_MAX)),
            salt: Some(Len::range(SALT_MIN, SALT_MAX)),
            info: Some(Len::range(INFO_MIN, INFO_MAX)),
            out: Some(Len::range(1, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(IKM_MIN, IKM_MAX).check("key", ikm.len())?;
        Len::range(SALT_MIN, SALT_MAX).check("salt", salt.len())?;
        Len::range(INFO_MIN, INFO_MAX).check("info", info.len())?;
        Len::range(1, OUT_MAX).check("out", out.len())?;
        // SAFETY: every pointer is a live slice passed with its length (checked above); out is writable for its length.
        let rc = unsafe {
            ffi::derive(
                self.hash,
                self.second,
                out.as_mut_ptr(),
                out.len(),
                ikm.as_bytes().as_ptr(),
                ikm.len(),
                salt.as_ptr(),
                salt.len(),
                info.as_ptr(),
                info.len(),
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::InvalidInput("derivation refused for these lengths"));
        }
        Ok(())
    }
}

/// Registry constructor. Optional enum parameter `hash`.
pub fn new(params: &Params) -> Result<Box<dyn Kdf>> {
    let hash = match params.opt_str("hash")? {
        None => 1,
        Some(h) => {
            ["sha256", "sha384", "sha512"]
                .iter()
                .position(|v| *v == h)
                .ok_or(Error::ParamOutOfRange("hash"))? as i32
                + 1
        }
    };
    Ok(Box::new(Impl { hash, second: 0 }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8448 section 3: Derive-Secret(early secret, "derived", "").
    #[test]
    #[cfg_attr(miri, ignore)]
    fn rfc8448_derived_secret() {
        let k = new(&Params::new()).unwrap();
        let es = SymmetricKey::from_bytes(
            &hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"),
            Len::fixed(32),
        )
        .unwrap();
        let empty_hash = hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let mut out = [0u8; 32];
        k.derive(&es, b"derived", &empty_hash, &mut out).unwrap();
        assert_eq!(
            out.to_vec(),
            hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
        );
    }
}
