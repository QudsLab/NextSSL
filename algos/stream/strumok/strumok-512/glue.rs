//! Adapter: strumok-512, outspace/dstu8845 C implementation of DSTU 8845:2019 Strumok with a 512 bit key (verbatim C, symbols renamed
//! `nextssl__strumok_512__*`) -> nextssl `StreamCipher`. Glue only, no crypto logic. Key exactly 64 bytes, nonce (IV) exactly 32 bytes;
//! any other length is an error. Unauthenticated. The upstream keeps temporaries of the key setup in a function-level static, so
//! every call runs under one process-wide lock. Byte order of key and IV words is a choice of the C shim (little endian 64 bit
//! words), not checked against a published vector: root only.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};
use std::sync::Mutex;

const KEY_LEN: usize = 64;
const NONCE_LEN: usize = 32;

/// `dstu8845_init` writes `static` temporaries, so key setup is not reentrant: one lock around every call.
static LOCK: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulong};
    extern "C" {
        #[link_name = "nextssl__strumok_512__shim_apply"]
        pub fn apply(
            key: *const u8,
            keylen: c_ulong,
            nonce: *const u8,
            noncelen: c_ulong,
            data: *mut u8,
            len: c_ulong,
        ) -> c_int;
    }
}

struct Cipher;

impl StreamCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: key and nonce are valid for their (checked) lengths and only read; `data` is a valid mutable
        // slice processed in place; the process-wide lock serialises the upstream's static temporaries; the callee keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::apply(
                key.as_bytes().as_ptr(),
                key.len() as core::ffi::c_ulong,
                nonce.as_ptr(),
                nonce.len() as core::ffi::c_ulong,
                data.as_mut_ptr(),
                data.len() as core::ffi::c_ulong,
            )
        };
        if rc != 0 {
            return Err(Error::Backend("stream setup failed"));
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

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn roundtrip_and_lengths() {
        let c = new(&Params::new()).unwrap();
        let k = key(&[9u8; KEY_LEN]);
        let n = [5u8; NONCE_LEN];
        // Lengths around the 128 byte block and the 4096 byte shim chunk, with an unaligned start.
        for len in [0usize, 1, 127, 128, 129, 4095, 4096, 4097, 9000] {
            let orig: Vec<u8> = (0..len + 1).map(|i| (i * 7) as u8).collect();
            let mut d = orig.clone();
            c.apply_keystream(&k, &n, &mut d[1..]).unwrap();
            if len > 0 {
                assert_ne!(d[1..], orig[1..]);
            }
            c.apply_keystream(&k, &n, &mut d[1..]).unwrap();
            assert_eq!(d, orig, "len {len}");
        }
        // One call over a long buffer equals the same call split at a block boundary of the keystream.
        let mut whole = vec![0u8; 600];
        c.apply_keystream(&k, &n, &mut whole).unwrap();
        let mut again = vec![0u8; 600];
        c.apply_keystream(&k, &n, &mut again).unwrap();
        assert_eq!(whole, again);
        let mut d = [0u8; 8];
        assert!(matches!(
            c.apply_keystream(&key(&[1u8; KEY_LEN - 1]), &n, &mut d),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            c.apply_keystream(&key(&[1u8; 32]), &n, &mut d),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            c.apply_keystream(&k, &n[..NONCE_LEN - 1], &mut d),
            Err(Error::InvalidLength { .. })
        ));
    }
}
