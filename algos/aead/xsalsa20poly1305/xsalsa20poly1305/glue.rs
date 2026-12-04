//! Adapter: xsalsa20poly1305 (SUPERCOP crypto_secretbox) (ref) (verbatim C, symbols renamed `nextssl__xsalsa20poly1305__*`) -> nextssl `Aead` (no associated data).
//! Generated wiring, no crypto logic (NaCl `crypto_secretbox` API). The upstream works on buffers padded with
//! ZEROBYTES leading zeros (plaintext side) / BOXZEROBYTES leading zeros (ciphertext side); this glue adds and strips
//! that padding. `seal` returns `box` = the (ZEROBYTES - BOXZEROBYTES)-byte authenticator followed by the ciphertext
//! (NaCl layout, authenticator first). Non-empty associated data is rejected (`Unsupported`), never ignored.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: usize = 32;
const NONCE: usize = 24;
const ZERO: usize = 32;
const BOXZERO: usize = 16;
const TAG: usize = ZERO - BOXZERO;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulonglong};
    extern "C" {
        #[link_name = "nextssl__xsalsa20poly1305__crypto_secretbox"]
        pub fn boxit(
            c: *mut u8,
            m: *const u8,
            mlen: c_ulonglong,
            n: *const u8,
            k: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__xsalsa20poly1305__crypto_secretbox_open"]
        pub fn unbox(
            m: *mut u8,
            c: *const u8,
            clen: c_ulonglong,
            n: *const u8,
            k: *const u8,
        ) -> c_int;
    }
}

struct A;

impl A {
    fn check(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8]) -> Result<()> {
        Len::fixed(KEY).check("key", key.len())?;
        Len::fixed(NONCE).check("nonce", nonce.len())?;
        if !aad.is_empty() {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}

impl Aead for A {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY)),
            nonce: Some(Len::fixed(NONCE)),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.check(key, nonce, aad)?;
        let mut m = Zeroizing::new(vec![0u8; ZERO + pt.len()]);
        m[ZERO..].copy_from_slice(pt);
        let mut c = vec![0u8; ZERO + pt.len()];
        // SAFETY: m and c both hold ZERO + pt.len() bytes, the length passed; nonce/key lengths were checked above.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::boxit(
                c.as_mut_ptr(),
                m.as_ptr(),
                m.len() as core::ffi::c_ulonglong,
                nonce.as_ptr(),
                key.as_bytes().as_ptr(),
            )
        };
        if rc != 0 || c[..BOXZERO].iter().any(|&b| b != 0) {
            return Err(Error::Backend("seal failed"));
        }
        Ok(c[BOXZERO..].to_vec())
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.check(key, nonce, aad)?;
        Len::range(TAG, usize::MAX).check("ciphertext", ct.len())?;
        let mut c = vec![0u8; BOXZERO + ct.len()];
        c[BOXZERO..].copy_from_slice(ct);
        let mut m = Zeroizing::new(vec![0u8; c.len()]);
        // SAFETY: c and m both hold BOXZERO + ct.len() bytes, the length passed; nonce/key lengths were checked above.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::unbox(
                m.as_mut_ptr(),
                c.as_ptr(),
                c.len() as core::ffi::c_ulonglong,
                nonce.as_ptr(),
                key.as_bytes().as_ptr(),
            )
        };
        if rc != 0 {
            m.fill(0);
            return Err(Error::AuthenticationFailed);
        }
        Ok(Zeroizing::new(m[ZERO..].to_vec()))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(A))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: usize) -> SymmetricKey {
        SymmetricKey::from_bytes(&vec![7u8; n], Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn roundtrip_tamper_and_lengths() {
        let a = new(&Params::new()).unwrap();
        let k = key(KEY);
        let n = vec![3u8; NONCE];
        let ct = a.seal(&k, &n, b"", b"hello world").unwrap();
        assert_eq!(ct.len(), 11 + TAG);
        assert_eq!(&a.open(&k, &n, b"", &ct).unwrap()[..], b"hello world");
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_eq!(
            a.open(&k, &n, b"", &bad).unwrap_err(),
            Error::AuthenticationFailed
        );
        assert!(matches!(
            a.seal(&key(KEY + 1), &n, b"", b"x"),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            a.seal(&k, &[3u8; NONCE + 1], b"", b"x"),
            Err(Error::InvalidLength { .. })
        ));
        assert_eq!(a.seal(&k, &n, b"ad", b"x").unwrap_err(), Error::Unsupported);
    }
}
