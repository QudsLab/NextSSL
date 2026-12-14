//! Adapter: bee2 bakeKDF (verbatim C, symbols renamed) -> nextssl `Kdf`.
//! STB 34.101.66 section 6.1.3 bakeKDF: Y = belt-hash(secret || iv), key = belt-keyrep(Y, D=num, I=0). info = num as 8 bytes little-endian (exactly 8); output exactly 32 bytes.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Mapping: ikm = secret, salt = Botan salt,
//! info = Botan label. Param `hash` selects the hash; the spec string comes from the fixed table below (never from input).

use core::ffi::{c_char, c_int, CStr};
use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const IKM_MAX: usize = 1 << 20;
const SALT_MAX: usize = 1 << 16;

/// (param value, Botan spec, digest length)
const TABLE: &[(&str, &CStr, usize)] = &[("belt", c"bake-kdf", 32)];

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__bake_kdf__derive"]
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
}

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, IKM_MAX)),
            salt: Some(Len::range(0, SALT_MAX)),
            info: Some(Len::fixed(8)),
            out: Some(Len::fixed(32)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, IKM_MAX).check("ikm", ikm.len())?;
        Len::range(0, SALT_MAX).check("salt", salt.len())?;
        Len::fixed(32).check("out", out.len())?;
        Len::fixed(8).check("info", info.len())?;
        // bee2 takes `num` as a size_t: on a 32-bit target (wasm32) a value above u32::MAX cannot be passed on.
        let mut num = [0u8; 8];
        num.copy_from_slice(info);
        if usize::try_from(u64::from_le_bytes(num)).is_err() {
            return Err(Error::InvalidInput(
                "bake-kdf: info (num) exceeds this platform's size_t",
            ));
        }
        if ffi::run(self.spec, ikm.as_bytes(), salt, info, out) {
            Ok(())
        } else {
            out.fill(0);
            Err(Error::Backend("bake-kdf"))
        }
    }
}

/// Registry constructor. Param `hash` (enum, only `belt`).
pub fn new(params: &Params) -> Result<Box<dyn Kdf>> {
    let want = params.opt_str("hash")?.unwrap_or("belt");
    let (_, spec, _) = TABLE
        .iter()
        .find(|(n, _, _)| *n == want)
        .ok_or(Error::ParamOutOfRange("hash"))?;
    Ok(Box::new(Impl { spec }))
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
