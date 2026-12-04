//! Adapter: speck128256ctr (SUPERCOP crypto_stream ref, verbatim C) -> nextssl `StreamCipher`. No crypto logic: the keystream is
//! the upstream's; every call starts at the block counter given in the nonce.
use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};

const KEY: usize = 32;
const NONCE: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__speck128256ctr__xor"]
        pub fn xor(
            data: *mut u8,
            len: usize,
            nonce: *const u8,
            nonce_len: usize,
            key: *const u8,
            key_len: usize,
        ) -> c_int;
    }
}

struct Cipher;

impl StreamCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY)),
            nonce: Some(Len::fixed(NONCE)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        Len::fixed(KEY).check("key", key.len())?;
        Len::fixed(NONCE).check("nonce", nonce.len())?;
        // SAFETY: data is a live mutable slice of data.len() bytes; nonce and key have the checked lengths that are
        // passed alongside; the shim keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::xor(
                data.as_mut_ptr(),
                data.len(),
                nonce.as_ptr(),
                NONCE,
                key.as_bytes().as_ptr(),
                KEY,
            )
        };
        if rc != 0 {
            return Err(Error::Backend("allocation failed"));
        }
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Cipher))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystream_is_its_own_inverse() {
        let c = new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[7u8; KEY], Len::fixed(KEY)).unwrap();
        let n = [3u8; NONCE];
        let mut d = [0x5au8; 77];
        c.apply_keystream(&k, &n, &mut d).unwrap();
        assert_ne!(d, [0x5au8; 77]);
        c.apply_keystream(&k, &n, &mut d).unwrap();
        assert_eq!(d, [0x5au8; 77]);
        assert!(c.apply_keystream(&k, &[0u8; NONCE + 1], &mut d).is_err());
    }
}
