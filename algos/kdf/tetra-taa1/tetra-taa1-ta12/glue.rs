//! Adapter: TETRA TA12/TA22 (response RES and derived cipher key DCK from session key KS and challenge RAND) (midnightbluelabs/tetra_crypto taa1.c, verbatim C, symbols renamed `nextssl__tetra_taa1_ta12__*`) -> nextssl `Kdf`.
//! Glue only, no crypto logic. Shape: ikm = KS (16 bytes), salt = RAND (10 bytes), no info, output = RES (4 bytes) || DCK (10 bytes), exactly 14 bytes.
//! Kind kdf is the closest fit for a keyed challenge-response function. Tier unverified (reconstructed from firmware).

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const IKM: usize = 16;
const SALT: usize = 10;
const OUT: usize = 14;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__tetra_taa1_ta12__shim_derive"]
        pub fn derive(key: *const u8, challenge: *const u8, out: *mut u8) -> c_int;
    }
}

struct Impl;

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(IKM)),
            salt: Some(Len::fixed(SALT)),
            info: Some(Len::fixed(0)),
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(IKM).check("ikm", ikm.len())?;
        Len::fixed(SALT).check("salt", salt.len())?;
        Len::fixed(0).check("info", info.len())?;
        Len::fixed(OUT).check("out", out.len())?;
        // SAFETY: ikm is valid for 16 bytes and salt for 10 (both checked) and only read; out is valid for 14 bytes
        // (checked) and written; the callee keeps no pointer and has no global state.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::derive(ikm.as_bytes().as_ptr(), salt.as_ptr(), out.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("tetra taa1 failed"));
        }
        Ok(())
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn deterministic_and_lengths() {
        let k = new(&Params::new()).unwrap();
        let ikm = key(&[0x11u8; 16]);
        let (mut a, mut b) = ([0u8; OUT], [0u8; OUT]);
        k.derive(&ikm, &[0x22u8; 10], &[], &mut a).unwrap();
        k.derive(&ikm, &[0x22u8; 10], &[], &mut b).unwrap();
        assert_eq!(a, b);
        k.derive(&ikm, &[0x23u8; 10], &[], &mut b).unwrap();
        assert_ne!(a, b);
        assert!(k.derive(&key(&[0u8; 15]), &[0u8; 10], &[], &mut a).is_err());
        assert!(k.derive(&ikm, &[0u8; 9], &[], &mut a).is_err());
        assert!(k.derive(&ikm, &[0u8; 10], b"x", &mut a).is_err());
        assert!(k
            .derive(&ikm, &[0u8; 10], &[], &mut [0u8; OUT - 1])
            .is_err());
    }
}
