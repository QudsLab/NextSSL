//! Adapter: libtomcrypt OCB3 (RFC 7253 algorithm) over AES-128 (verbatim C, symbols renamed `nextssl__aes_128_ocb3__*`) -> nextssl `Aead`.
//! Glue only, no crypto logic. Output of `seal` is `ciphertext || tag` with a 16-byte tag; the nonce is 1..=15 bytes (libtomcrypt's
//! range); AES is taken from the upstream cipher descriptor registry (registered once under `std::sync::Once`).

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};
use std::sync::Once;

const KEY: usize = 16;
const TAG: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulong};
    extern "C" {
        #[link_name = "nextssl__aes_128_ocb3__shim_init"]
        pub fn init() -> c_int;
        #[link_name = "nextssl__aes_128_ocb3__shim_seal"]
        pub fn seal(
            key: *const u8,
            keylen: c_ulong,
            nonce: *const u8,
            noncelen: c_ulong,
            aad: *const u8,
            aadlen: c_ulong,
            pt: *const u8,
            ptlen: c_ulong,
            ct: *mut u8,
            tag: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__aes_128_ocb3__shim_open"]
        pub fn open(
            key: *const u8,
            keylen: c_ulong,
            nonce: *const u8,
            noncelen: c_ulong,
            aad: *const u8,
            aadlen: c_ulong,
            ct: *const u8,
            ctlen: c_ulong,
            tag: *const u8,
            pt: *mut u8,
        ) -> c_int;
    }
}

static INIT: Once = Once::new();

fn ensure_init() -> Result<()> {
    let mut rc = 0;
    // SAFETY: shim_init takes no arguments and only registers the AES descriptor in upstream tables; run once.
    #[allow(unsafe_code)]
    INIT.call_once(|| rc = unsafe { ffi::init() });
    if rc != 0 {
        return Err(Error::Backend("cipher registration failed"));
    }
    Ok(())
}

fn nonce_len() -> Len {
    Len::range(1, 15)
}

struct A;

impl A {
    fn check(&self, key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
        Len::fixed(KEY).check("key", key.len())?;
        nonce_len().check("nonce", nonce.len())?;
        ensure_init()
    }
}

impl Aead for A {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY)),
            nonce: Some(nonce_len()),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.check(key, nonce)?;
        let mut out = vec![0u8; pt.len() + TAG];
        let (ct, tag) = out.split_at_mut(pt.len());
        // SAFETY: ct holds pt.len() bytes and tag TAG bytes (what the callee writes); every other pointer comes from
        // a live slice with its length passed alongside; key/nonce lengths checked above.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::seal(
                key.as_bytes().as_ptr(),
                key.len() as core::ffi::c_ulong,
                nonce.as_ptr(),
                nonce.len() as core::ffi::c_ulong,
                aad.as_ptr(),
                aad.len() as core::ffi::c_ulong,
                pt.as_ptr(),
                pt.len() as core::ffi::c_ulong,
                ct.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("seal failed"));
        }
        Ok(out)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.check(key, nonce)?;
        Len::range(TAG, usize::MAX).check("ciphertext", ct.len())?;
        let (body, tag) = ct.split_at(ct.len() - TAG);
        let mut out = Zeroizing::new(vec![0u8; body.len()]);
        // SAFETY: out holds body.len() bytes (all the callee writes); body/tag/aad/key/nonce are live slices with
        // their lengths passed alongside; tag has exactly TAG bytes.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::open(
                key.as_bytes().as_ptr(),
                key.len() as core::ffi::c_ulong,
                nonce.as_ptr(),
                nonce.len() as core::ffi::c_ulong,
                aad.as_ptr(),
                aad.len() as core::ffi::c_ulong,
                body.as_ptr(),
                body.len() as core::ffi::c_ulong,
                tag.as_ptr(),
                out.as_mut_ptr(),
            )
        };
        match rc {
            0 => Ok(out),
            1 => {
                out.fill(0);
                Err(Error::AuthenticationFailed)
            }
            _ => Err(Error::Backend("open failed")),
        }
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(A))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn key(n: usize) -> SymmetricKey {
        SymmetricKey::from_bytes(&vec![7u8; n], Len::range(0, usize::MAX)).unwrap()
    }

    const KATS: &[(&str, &str, &str, &str, &str)] = &[
        (
            "000102030405060708090a0b0c0d0e0f",
            "000102030405060708090a0b",
            "",
            "",
            "197b9c3c441d3c83eafb2bef633b9182",
        ),
        (
            "000102030405060708090a0b0c0d0e0f",
            "000102030405060708090a0b",
            "0001020304050607",
            "0001020304050607",
            "92b657130a74b85a16dc76a46d47e1ead537209e8a96d14e",
        ),
        (
            "000102030405060708090a0b0c0d0e0f",
            "000102030405060708090a0b",
            "0001020304050607",
            "",
            "98b91552c8c009185044e30a6eb2fe21",
        ),
        (
            "000102030405060708090a0b0c0d0e0f",
            "000102030405060708090a0b",
            "",
            "0001020304050607",
            "92b657130a74b85a971effcae19ad4716f88e87b871fbeed",
        ),
        (
            "000102030405060708090a0b0c0d0e0f",
            "000102030405060708090a0b",
            "000102030405060708090a0b0c0d0e0f",
            "000102030405060708090a0b0c0d0e0f",
            "bea5e8798dbe7110031c144da0b26122776c9924d6723a1fc4524532ac3e5beb",
        ),
    ];

    #[test]
    fn known_answers() {
        let a = new(&Params::new()).unwrap();
        for (k, n, ad, pt, ct) in KATS.iter().copied() {
            let k = SymmetricKey::from_bytes(&unhex(k), Len::fixed(KEY)).unwrap();
            let got = a.seal(&k, &unhex(n), &unhex(ad), &unhex(pt)).unwrap();
            assert_eq!(got, unhex(ct));
            assert_eq!(
                &a.open(&k, &unhex(n), &unhex(ad), &unhex(ct)).unwrap()[..],
                &unhex(pt)[..]
            );
        }
    }

    #[test]
    fn roundtrip_tamper_and_lengths() {
        let a = new(&Params::new()).unwrap();
        let k = key(KEY);
        let n = vec![3u8; 12];
        let ct = a.seal(&k, &n, b"aad", b"hello world").unwrap();
        assert_eq!(ct.len(), 11 + TAG);
        assert_eq!(&a.open(&k, &n, b"aad", &ct).unwrap()[..], b"hello world");
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_eq!(
            a.open(&k, &n, b"aad", &bad).unwrap_err(),
            Error::AuthenticationFailed
        );
        assert_eq!(
            a.open(&k, &n, b"aaD", &ct).unwrap_err(),
            Error::AuthenticationFailed
        );
        assert!(matches!(
            a.seal(&key(KEY + 1), &n, b"", b"x"),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            a.seal(&k, &[3u8; 16], b"", b"x"),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            a.seal(&k, &[], b"", b"x"),
            Err(Error::InvalidLength { .. })
        ));
        // empty plaintext and empty aad
        let e = a.seal(&k, &n, b"", b"").unwrap();
        assert_eq!(e.len(), TAG);
        assert!(a.open(&k, &n, b"", &e).unwrap().is_empty());
    }
}
