//! Adapter: fubuki (eSTREAM ECRYPT synchronous API, verbatim C, symbols renamed `nextssl__fubuki__*`) -> nextssl `BlockMode`.
//! Generated wiring, no crypto logic. Key 16 bytes, IV 16 bytes (ECRYPT_KEYSIZE(0)/IVSIZE(0) of the upstream header).
//! CryptMT-Fubuki is not a keystream XOR: encryption (hmnencode) and decryption (hmndecode) differ and work on whole
//! 16-byte blocks (4 * Tuple words), so it is a `BlockMode` with block 16; other lengths are an error (the upstream
//! only prints a message and returns). Unauthenticated: pair with a MAC.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 16;
/// 4 * Tuple (Log_Tuple 2) bytes: the unit of hmnencode / hmndecode.
const BLOCK: usize = 16;

/// The upstream keeps its key-dependent tables and its Mersenne Twister state in globals, so two calls at the
/// same time would overwrite each other's state: every call holds this lock.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__fubuki__shim_crypt"]
        pub fn crypt(
            key: *const u8,
            keylen: c_int,
            iv: *const u8,
            ivlen: c_int,
            input: *const u8,
            out: *mut u8,
            len: u32,
            decrypt: c_int,
        ) -> c_int;
    }
}

struct Cipher;

impl Cipher {
    fn run(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        input: &[u8],
        decrypt: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        if input.len() % BLOCK != 0 {
            return Err(Error::InvalidInput(
                "fubuki: data is not a multiple of 16 bytes",
            ));
        }
        let len = u32::try_from(input.len()).map_err(|_| Error::InvalidInput("data too long"))?;
        let mut out = Zeroizing::new(vec![0u8; input.len()]);
        let _guard = LOCK
            .lock()
            .map_err(|_| Error::Backend("fubuki lock poisoned"))?;
        // SAFETY: key and nonce are valid for exactly KEY_LEN / NONCE_LEN bytes (checked above) and are only read;
        // `input` is read for `len` bytes and `out` holds `len` bytes, all the callee writes; the buffers do not
        // overlap and the callee keeps no pointer. The lock serialises the upstream's global state.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::crypt(
                key.as_bytes().as_ptr(),
                KEY_LEN as core::ffi::c_int,
                nonce.as_ptr(),
                NONCE_LEN as core::ffi::c_int,
                input.as_ptr(),
                out.as_mut_ptr(),
                len,
                core::ffi::c_int::from(decrypt),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("fubuki setup failed"));
        }
        Ok(out)
    }
}

impl BlockMode for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            block: Some(Len::fixed(BLOCK)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        Ok(self.run(key, nonce, pt, false)?.to_vec())
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.run(key, nonce, ct, true)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Cipher))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_lengths() {
        let c = new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[6u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        let n = [1u8; NONCE_LEN];
        let pt: Vec<u8> = (0..48u8).map(|i| i.wrapping_mul(7)).collect();
        let ct = c.encrypt(&k, &n, &pt).unwrap();
        assert_ne!(ct, pt);
        assert_eq!(&c.decrypt(&k, &n, &ct).unwrap()[..], &pt[..]);
        assert!(c.encrypt(&k, &n, &pt[..47]).is_err());
        assert!(c.encrypt(&k, &n[..15], &pt).is_err());
    }
}
