//! Adapter: Botan 3.14.1 `KDF2({H})` (verbatim amalgamation, namespace renamed) -> nextssl `Kdf`.
//! SM2 KDF: SM3(Z || ct_be32) for ct = 1, 2, ... (the X9.63/KDF2 construction with SM3); salt and label are appended to Z as Botan KDF2 does (P = salt || label); SM2 itself uses them empty.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Mapping: ikm = secret, salt = Botan salt,
//! info = Botan label. Param `hash` selects the hash; the spec string comes from the fixed table below (never from input).

use core::ffi::{c_char, c_int, CStr};
use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const IKM_MAX: usize = 1 << 20;
const SALT_MAX: usize = 1 << 16;
const INFO_MAX: usize = 1 << 16;
const OUT_MAX: usize = 1048576;

/// (param value, Botan spec, digest length)
const TABLE: &[(&str, &CStr, usize)] = &[("sm3", c"KDF2(SM3)", 32)];

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__sm2_kdf__derive"]
        #[allow(clippy::too_many_arguments)]
        fn derive(
            spec: *const c_char,
            out: *mut u8,
            outlen: usize,
            secret: *const u8,
            secretlen: usize,
            salt: *const u8,
            saltlen: usize,
            label: *const u8,
            labellen: usize,
        ) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn run(
        spec: &CStr,
        secret: &[u8],
        salt: &[u8],
        label: &[u8],
        out: &mut [u8],
    ) -> bool {
        // SAFETY: `spec` is a NUL-terminated static string; every other pointer comes from a valid slice and is
        // read/written only for the length passed with it; the callee keeps no pointer after returning and catches
        // every C++ exception.
        let rc = unsafe {
            derive(
                spec.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
                secret.as_ptr(),
                secret.len(),
                salt.as_ptr(),
                salt.len(),
                label.as_ptr(),
                label.len(),
            )
        };
        rc == 0
    }
}

struct Impl {
    spec: &'static CStr,
    out_max: usize,
}

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, IKM_MAX)),
            salt: Some(Len::range(0, SALT_MAX)),
            info: Some(Len::range(0, INFO_MAX)),
            out: Some(Len::range(1, self.out_max)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, IKM_MAX).check("ikm", ikm.len())?;
        Len::range(0, SALT_MAX).check("salt", salt.len())?;
        Len::range(0, INFO_MAX).check("info", info.len())?;
        Len::range(1, self.out_max).check("out", out.len())?;
        if ffi::run(self.spec, ikm.as_bytes(), salt, info, out) {
            Ok(())
        } else {
            out.fill(0);
            Err(Error::Backend("botan kdf"))
        }
    }
}

/// Registry constructor. Param `hash` (enum, only `sm3`).
pub fn new(params: &Params) -> Result<Box<dyn Kdf>> {
    let want = params.opt_str("hash")?.unwrap_or("sm3");
    let (_, spec, dlen) = TABLE
        .iter()
        .find(|(n, _, _)| *n == want)
        .ok_or(Error::ParamOutOfRange("hash"))?;
    Ok(Box::new(Impl {
        spec,
        out_max: {
            let _ = dlen;
            OUT_MAX
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_lengths() {
        let k = new(&Params::default()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; 16], Len::range(1, IKM_MAX)).unwrap();
        let mut empty: [u8; 0] = [];
        assert!(k.derive(&key, b"", b"", &mut empty).is_err());
    }
}
