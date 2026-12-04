//! Adapter: gost-engine gost89.c GOST 28147-89 MAC (imitovstavka, GOST 28147-89 section 5 / RFC 5830 section 8), substitution
//! block Gost28147_CryptoProParamSetB (verbatim C, symbols renamed `nextssl__gost28147_89_mac_cryptopro_b__*`) -> nextssl `Mac`. 32-byte key, 4-byte (32-bit) MAC,
//! zero IV; messages shorter than two blocks are zero-padded to two blocks (upstream rule). Glue only, no crypto logic.
//! Generated wiring, UNTESTED (not yet compiled).

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY_LEN: usize = 32;
const TAG_LEN: usize = 4;
const MSG_MAX: usize = (u32::MAX as usize) - 8;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_uint};
    extern "C" {
        #[link_name = "nextssl__gost28147_89_mac_cryptopro_b__shim_mac"]
        pub fn mac(key: *const u8, data: *const u8, len: c_uint, out: *mut u8) -> c_int;
    }
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        Len::range(0, MSG_MAX).check("data", data.len())?;
        // SAFETY: key has exactly KEY_LEN bytes (checked), data data.len() bytes (fits c_uint, checked), out exactly
        // TAG_LEN bytes (what the callee writes); the callee keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::mac(
                key.as_bytes().as_ptr(),
                data.as_ptr(),
                data.len() as core::ffi::c_uint,
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("gost mac failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_lengths() {
        let m = new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[7u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        let (mut a, mut b) = ([0u8; TAG_LEN], [0u8; TAG_LEN]);
        m.tag(&k, b"hello world", &mut a).unwrap();
        m.tag(&k, b"hello world", &mut b).unwrap();
        assert_eq!(a, b);
        assert!(m.tag(&k, b"x", &mut [0u8; 8]).is_err());
    }
}
