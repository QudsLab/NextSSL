//! Adapter: Bernstein ChaCha12 (SUPERCOP crypto_stream/chacha12/e/ref, eSTREAM ECRYPT synchronous API, verbatim C, symbols renamed
//! `nextssl__chacha12_djb__*`) -> nextssl `StreamCipher`. Key 32 bytes, nonce 8 bytes, 64-bit block counter from 0.
//! Raw keystream XOR, unauthenticated: pair with a MAC.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 8;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__chacha12_djb__shim_apply"]
        pub fn apply(
            key: *const u8,
            keylen: c_int,
            iv: *const u8,
            ivlen: c_int,
            data: *mut u8,
            len: u32,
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
        let len = u32::try_from(data.len()).map_err(|_| Error::InvalidInput("data too long"))?;
        // SAFETY: key and nonce are valid for exactly KEY_LEN / NONCE_LEN bytes (checked above) and are only read;
        // `data` is a valid mutable slice of `len` bytes, processed in place; the callee keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::apply(
                key.as_bytes().as_ptr(),
                KEY_LEN as core::ffi::c_int,
                nonce.as_ptr(),
                NONCE_LEN as core::ffi::c_int,
                data.as_mut_ptr(),
                len,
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
    use serde_json::Value as J;
    use std::path::PathBuf;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex length");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn key(bytes: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(bytes, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn sizes_match_metadata() {
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.key, Some(Len::fixed(KEY_LEN)));
        assert_eq!(s.nonce, Some(Len::fixed(NONCE_LEN)));
    }

    #[test]
    fn rejects_bad_lengths_without_touching_data() {
        let c = new(&Params::new()).unwrap();
        for bad in [0usize, 16, 31, 33, 64] {
            let mut d = [0xAAu8; 20];
            let r = c.apply_keystream(&key(&vec![1u8; bad]), &[0u8; NONCE_LEN], &mut d);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "key {bad}");
            assert_eq!(d, [0xAAu8; 20]);
        }
        let k = key(&[1u8; KEY_LEN]);
        for bad in [0usize, 4, 7, 9, 12, 16] {
            let mut d = [0xAAu8; 20];
            let r = c.apply_keystream(&k, &vec![0u8; bad], &mut d);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "nonce {bad}");
            assert_eq!(d, [0xAAu8; 20]);
        }
    }

    #[test]
    fn published_vectors_in_djb_layout() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("djb-layout.json");
        let doc: J = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["algorithm"], "chacha12-djb");
        let c = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let nonce = unhex(v["nonce_hex"].as_str().unwrap());
            let offset = v.get("offset").and_then(J::as_u64).unwrap_or(0) as usize;
            let pt = unhex(v["data_hex"].as_str().unwrap());
            let ct = unhex(v["out_hex"].as_str().unwrap());
            // `offset` bytes of keystream are skipped by processing that many zero bytes first.
            let mut buf = vec![0u8; offset];
            buf.extend_from_slice(&pt);
            c.apply_keystream(&k, &nonce, &mut buf).unwrap();
            assert_eq!(&buf[offset..], &ct[..], "encrypt {id}");
            let mut back = vec![0u8; offset];
            back.extend_from_slice(&ct);
            c.apply_keystream(&k, &nonce, &mut back).unwrap();
            assert_eq!(&back[offset..], &pt[..], "decrypt {id}");
            n += 1;
        }
        assert!(n >= 3, "too few KATs ran: {n}");
    }
}
