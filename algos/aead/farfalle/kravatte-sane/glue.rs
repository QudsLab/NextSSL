//! Adapter: Kravatte-SANE (XKCP, Kravatte (Farfalle on Keccak-p[1600, 6 rounds]) deck function; verbatim C, symbols renamed `nextssl__kravatte_sane__*`) -> nextssl `Aead`. Glue only,
//! no crypto logic. SANE (session AE with a nonce), one message per session: nonce 1..=64 bytes; ciphertext = T0 || C || T, T0 the 16-byte tag of the session start, T the 16-byte message tag.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: (usize, usize) = (16, 199);
const NONCE: (usize, usize) = (1, 64);
/// bytes added to the plaintext
const OVERHEAD: usize = 32;
const DATA_MAX: usize = 1 << 28;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__kravatte_sane__shim_seal"]
        pub fn seal(
            key: *const u8,
            keylen: usize,
            nonce: *const u8,
            noncelen: usize,
            ad: *const u8,
            adlen: usize,
            buf: *const u8,
            len: usize,
            out: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__kravatte_sane__shim_open"]
        pub fn open(
            key: *const u8,
            keylen: usize,
            nonce: *const u8,
            noncelen: usize,
            ad: *const u8,
            adlen: usize,
            ct: *const u8,
            len: usize,
            out: *mut u8,
        ) -> c_int;
        #[cfg(all(test, not(target_family = "wasm")))]
        #[link_name = "nextssl__kravatte_sane__shim_selftest"]
        pub fn selftest() -> c_int;
    }
}

fn check(key: &SymmetricKey, nonce: &[u8], aad: &[u8]) -> Result<()> {
    Len::range(KEY.0, KEY.1).check("key", key.len())?;
    Len::range(NONCE.0, NONCE.1).check("nonce", nonce.len())?;
    Len::range(0, DATA_MAX).check("associated data", aad.len())
}

struct Impl;

impl Aead for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY.0, KEY.1)),
            nonce: Some(Len::range(NONCE.0, NONCE.1)),
            tag: Some(Len::fixed(OVERHEAD)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        check(key, nonce, aad)?;
        Len::range(0, DATA_MAX).check("plaintext", pt.len())?;
        let mut out = vec![0u8; pt.len() + OVERHEAD];
        // SAFETY: key, nonce, aad and pt valid for their lengths; out holds 16 + pt.len() + 16 bytes; the callee keeps
        // no pointer.
        let rc = unsafe {
            ffi::seal(
                key.as_bytes().as_ptr(),
                key.len(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                pt.as_ptr(),
                pt.len(),
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("kravatte-sane: XKCP refused"));
        }
        Ok(out)
    }

    #[allow(unsafe_code)]
    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        check(key, nonce, aad)?;
        Len::range(OVERHEAD, DATA_MAX + OVERHEAD).check("ciphertext", ct.len())?;
        let len = ct.len() - OVERHEAD;
        let mut out = Zeroizing::new(vec![0u8; len]);
        // SAFETY: key, nonce and aad valid for their lengths; ct is 16 + len + 16 bytes, out holds len bytes; the
        // callee keeps no pointer.
        let rc = unsafe {
            ffi::open(
                key.as_bytes().as_ptr(),
                key.len(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                ct.as_ptr(),
                len,
                out.as_mut_ptr(),
            )
        };
        match rc {
            0 => {
                out.truncate(len);
                Ok(out)
            }
            // `out` is wiped by the shim and again on drop
            1 => Err(Error::AuthenticationFailed),
            _ => Err(Error::Backend("kravatte-sane: XKCP refused")),
        }
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod round_trip {
    use super::*;

    #[test]
    fn round_trip_and_forgery() {
        let c = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[3u8; 32], Len::fixed(32)).unwrap();
        let nonce = vec![9u8; NONCE.0.max(NONCE.1.min(16))];
        for n in [0usize, 1, 16, 47, 300] {
            let pt: Vec<u8> = (0..n).map(|i| (i * 3) as u8).collect();
            let ct = c.seal(&key, &nonce, b"ad", &pt).unwrap();
            assert_eq!(ct.len(), n + OVERHEAD);
            assert_eq!(&c.open(&key, &nonce, b"ad", &ct).unwrap()[..], &pt[..]);
            assert_eq!(
                c.open(&key, &nonce, b"ae", &ct).unwrap_err(),
                Error::AuthenticationFailed
            );
            let mut bad = ct.clone();
            bad[0] ^= 1;
            assert_eq!(
                c.open(&key, &nonce, b"ad", &bad).unwrap_err(),
                Error::AuthenticationFailed
            );
        }
        assert!(c.open(&key, &nonce, b"ad", &[0u8; OVERHEAD - 1]).is_err());
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod xkcp_unit_test {
    #[test]
    #[allow(unsafe_code)]
    fn xkcp_checksum() {
        // SAFETY: no arguments; the harness uses its own buffers (it exits the process on a mismatch).
        assert_eq!(unsafe { super::ffi::selftest() }, 0);
    }
}
