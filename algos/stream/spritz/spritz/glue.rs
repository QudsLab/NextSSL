//! Adapter: Spritz stream cipher (Rivest and Schuldt 2014; Abderraouf Adjal's ArduinoSpritzCipher C library, verbatim,
//! symbols renamed `nextssl__spritz__*`) -> nextssl `StreamCipher`.
//! Glue only, no crypto logic. Key 1..=255 bytes, no nonce (nonce size 0; the library's separate IV setup is not wired).
//! Data is XORed with the Spritz keystream (the library XORs; the paper's reference adds modulo 256, which differs).
//! Unauthenticated: pair with a MAC.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};

const KEY_MIN: usize = 1;
const KEY_MAX: usize = 255;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__spritz__shim_apply"]
        pub fn apply(key: *const u8, keylen: usize, data: *mut u8, len: usize) -> c_int;
    }
}

struct Cipher;

impl StreamCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY_MIN, KEY_MAX)),
            nonce: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        if !(KEY_MIN..=KEY_MAX).contains(&key.len()) {
            return Err(Error::InvalidLength {
                what: "key",
                got: key.len(),
                min: KEY_MIN,
                max: KEY_MAX,
            });
        }
        Len::fixed(0).check("nonce", nonce.len())?;
        // SAFETY: the key is valid for key.len() bytes (1..=255, checked above) and only read; `data` is a valid
        // mutable slice of data.len() bytes, processed in place; the callee keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::apply(
                key.as_bytes().as_ptr(),
                key.len(),
                data.as_mut_ptr(),
                data.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("spritz setup failed"));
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

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn paper_keystream() {
        let c = new(&Params::new()).unwrap();
        for (k, expect) in [
            (
                &b"ABC"[..],
                "779a8e01f9e9cbc07fb96b7ec1936e242e54f18b6c3c76cf8fc82f222b20e4bb",
            ),
            (
                &b"spam"[..],
                "f0609a1df143cebf58dcff3d30b7c2599d2fb0dc2b7a12c4e89216cc5de92967",
            ),
            (
                &b"arcfour"[..],
                "1afa8b5ee337dbc722597f0fdc3a42c7754bf1036f54fb4aeb0335d4a4e9a36e",
            ),
        ] {
            let mut z = [0u8; 32];
            c.apply_keystream(&key(k), &[], &mut z).unwrap();
            assert_eq!(z.to_vec(), unhex(expect));
            c.apply_keystream(&key(k), &[], &mut z).unwrap();
            assert_eq!(z, [0u8; 32]);
        }
    }

    #[test]
    fn long_data_chunks_continue_keystream() {
        let c = new(&Params::new()).unwrap();
        let k = key(b"chunk-test-key");
        let mut a = vec![0u8; 70_000];
        c.apply_keystream(&k, &[], &mut a).unwrap();
        let mut b = vec![0u8; 65_535];
        c.apply_keystream(&k, &[], &mut b).unwrap();
        assert_eq!(a[..65_535], b[..]);
    }

    #[test]
    fn lengths_checked() {
        let c = new(&Params::new()).unwrap();
        let mut d = [0u8; 4];
        assert!(c.apply_keystream(&key(&[]), &[], &mut d).is_err());
        assert!(c.apply_keystream(&key(&[1u8; 256]), &[], &mut d).is_err());
        assert!(c.apply_keystream(&key(&[1u8; 255]), &[], &mut d).is_ok());
        assert!(c.apply_keystream(&key(b"k"), &[0u8; 1], &mut d).is_err());
    }
}
