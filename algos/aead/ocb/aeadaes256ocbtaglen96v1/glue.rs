//! Adapter: aeadaes256ocbtaglen96v1 (SUPERCOP crypto_aead, CAESAR OCB v1 reference code = RFC 7253 AEAD_AES_256_OCB_TAGLEN96)
//! (verbatim C, symbols renamed `nextssl__aeadaes256ocbtaglen96v1__*`) -> nextssl `Aead`.
//! No crypto logic. Output of `seal` is `ciphertext || tag`; the secret message number (nsec) is not used (always NULL).
//! The C code takes `unsigned` (32-bit) lengths: longer inputs are rejected here, never truncated.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: usize = 32;
const NONCE: usize = 12;
const TAG: usize = 12;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulonglong};
    extern "C" {
        #[link_name = "nextssl__aeadaes256ocbtaglen96v1__crypto_aead_encrypt"]
        pub fn seal(
            c: *mut u8,
            clen: *mut c_ulonglong,
            m: *const u8,
            mlen: c_ulonglong,
            ad: *const u8,
            adlen: c_ulonglong,
            nsec: *const u8,
            npub: *const u8,
            k: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__aeadaes256ocbtaglen96v1__crypto_aead_decrypt"]
        pub fn open(
            m: *mut u8,
            mlen: *mut c_ulonglong,
            nsec: *mut u8,
            c: *const u8,
            clen: c_ulonglong,
            ad: *const u8,
            adlen: c_ulonglong,
            npub: *const u8,
            k: *const u8,
        ) -> c_int;
    }
}

struct A;

impl A {
    fn check(&self, key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
        Len::fixed(KEY).check("key", key.len())?;
        Len::fixed(NONCE).check("nonce", nonce.len())
    }

    /// The C code keeps every length in an `unsigned`: refuse anything that would not fit.
    fn check_lengths(aad: &[u8], data: &[u8]) -> Result<()> {
        if u32::try_from(aad.len()).is_err() || u32::try_from(data.len()).is_err() {
            return Err(Error::InvalidInput("input too long"));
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
        self.check(key, nonce)?;
        Self::check_lengths(aad, pt)?;
        let total = pt
            .len()
            .checked_add(TAG)
            .ok_or(Error::InvalidInput("input too long"))?;
        let mut out = Vec::new();
        out.try_reserve_exact(total)
            .map_err(|_| Error::Backend("allocation failed"))?;
        out.resize(total, 0u8);
        let mut clen: core::ffi::c_ulonglong = 0;
        // SAFETY: out has room for plaintext + tag (all the callee writes); every other pointer comes
        // from a live slice whose length is passed alongside (all lengths fit in u32, checked above);
        // key/nonce lengths were checked above.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::seal(
                out.as_mut_ptr(),
                &mut clen,
                pt.as_ptr(),
                pt.len() as core::ffi::c_ulonglong,
                aad.as_ptr(),
                aad.len() as core::ffi::c_ulonglong,
                core::ptr::null(),
                nonce.as_ptr(),
                key.as_bytes().as_ptr(),
            )
        };
        if rc != 0 || clen as usize != out.len() {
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
        Self::check_lengths(aad, ct)?;
        let mut out = Zeroizing::new(Vec::new());
        out.try_reserve_exact(ct.len())
            .map_err(|_| Error::Backend("allocation failed"))?;
        out.resize(ct.len(), 0u8);
        let mut mlen: core::ffi::c_ulonglong = 0;
        // SAFETY: out holds ct.len() bytes, more than the callee writes (ct.len() - TAG); the other
        // pointers come from live slices with their lengths (all fit in u32, checked above);
        // key/nonce lengths were checked above, ct.len() >= TAG.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::open(
                out.as_mut_ptr(),
                &mut mlen,
                core::ptr::null_mut(),
                ct.as_ptr(),
                ct.len() as core::ffi::c_ulonglong,
                aad.as_ptr(),
                aad.len() as core::ffi::c_ulonglong,
                nonce.as_ptr(),
                key.as_bytes().as_ptr(),
            )
        };
        // The C code writes the plaintext before it checks the tag: wipe it on failure.
        if rc != 0 || mlen as usize != ct.len() - TAG {
            out.fill(0);
            return Err(Error::AuthenticationFailed);
        }
        out.truncate(mlen as usize);
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(A))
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

    fn load(name: &str) -> J {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    /// Any-length key, so tests can hand the glue wrong sizes.
    fn key(bytes: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(bytes, Len::range(0, usize::MAX)).unwrap()
    }

    /// `num2str(n, 96)`: 12-byte big-endian.
    fn num96(n: u64) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[4..].copy_from_slice(&n.to_be_bytes());
        b
    }

    #[test]
    fn sizes_match_metadata() {
        let s = A.sizes();
        assert_eq!(s.key, Some(Len::fixed(KEY)));
        assert_eq!(s.nonce, Some(Len::fixed(NONCE)));
        assert_eq!(s.tag, Some(Len::fixed(TAG)));
    }

    /// Explicit RFC 7253 Appendix A tuples (the file has some only for some parameter sets).
    #[test]
    fn rfc7253_tuples() {
        let a = new(&Params::new()).unwrap();
        let doc = load("rfc7253.json");
        assert_eq!(doc["algorithm"], "aeadaes256ocbtaglen96v1");
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let nonce = unhex(v["nonce_hex"].as_str().unwrap());
            let aad = unhex(v["aad_hex"].as_str().unwrap());
            let pt = unhex(v["pt_hex"].as_str().unwrap());
            let ct = unhex(v["ct_hex"].as_str().unwrap());
            assert_eq!(a.seal(&k, &nonce, &aad, &pt).unwrap(), ct, "seal {id}");
            assert_eq!(
                &a.open(&k, &nonce, &aad, &ct).unwrap()[..],
                &pt[..],
                "open {id}"
            );
            for pos in 0..ct.len() {
                let mut t = ct.clone();
                t[pos] ^= 1;
                assert_eq!(
                    a.open(&k, &nonce, &aad, &t).unwrap_err(),
                    Error::AuthenticationFailed,
                    "bitflip {pos} accepted {id}"
                );
            }
            let mut bad_aad = aad.clone();
            bad_aad.push(0);
            assert_eq!(
                a.open(&k, &nonce, &bad_aad, &ct).unwrap_err(),
                Error::AuthenticationFailed,
                "aad {id}"
            );
        }
    }

    /// RFC 7253 Appendix A "tests a wider variety of inputs" algorithm (128 iterations, all lengths
    /// 0..127 bytes of AAD and plaintext). The expected output is the value printed in the RFC.
    #[test]
    fn rfc7253_iterated() {
        let a = new(&Params::new()).unwrap();
        let doc = load("rfc7253.json");
        let it = &doc["iterated"];
        assert_eq!(it["keylen_bytes"].as_u64().unwrap() as usize, KEY);
        assert_eq!(it["taglen_bits"].as_u64().unwrap() as usize, TAG * 8);
        // K = zeros(KEYLEN-8) || num2str(TAGLEN,8)
        let mut kb = vec![0u8; KEY];
        kb[KEY - 1] = (TAG * 8) as u8;
        let k = key(&kb);
        let mut c: Vec<u8> = Vec::new();
        for i in 0..128u64 {
            let s = vec![0u8; i as usize];
            c.extend(a.seal(&k, &num96(3 * i + 1), &s, &s).unwrap());
            c.extend(a.seal(&k, &num96(3 * i + 2), b"", &s).unwrap());
            c.extend(a.seal(&k, &num96(3 * i + 3), &s, b"").unwrap());
        }
        assert_eq!(c.len() as u64, it["c_len"].as_u64().unwrap(), "length of C");
        let out = a.seal(&k, &num96(385), &c, b"").unwrap();
        assert_eq!(
            out,
            unhex(it["output_hex"].as_str().unwrap()),
            "RFC 7253 iterated output"
        );
        // and the open side of the same last message
        assert!(a.open(&k, &num96(385), &c, &out).unwrap().is_empty());
    }

    #[test]
    fn roundtrip_tamper_and_lengths() {
        let a = new(&Params::new()).unwrap();
        let k = key(&[7u8; KEY]);
        let n = vec![3u8; NONCE];
        let ct = a.seal(&k, &n, b"aad", b"hello world").unwrap();
        assert_eq!(ct.len(), 11 + TAG);
        assert_eq!(&a.open(&k, &n, b"aad", &ct).unwrap()[..], b"hello world");
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_eq!(
            a.open(&k, &n, b"aad", &bad).unwrap_err(),
            Error::AuthenticationFailed
        );
        for bad_len in [0usize, 1, KEY - 1, KEY + 1] {
            let r = a.seal(&key(&vec![1u8; bad_len]), &n, b"", b"x");
            assert!(
                matches!(r, Err(Error::InvalidLength { .. })),
                "key {bad_len}"
            );
        }
        assert!(matches!(
            a.seal(&k, &[3u8; NONCE + 1], b"", b"x"),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            a.seal(&k, &[3u8; NONCE - 1], b"", b"x"),
            Err(Error::InvalidLength { .. })
        ));
        for short in 0..TAG {
            assert!(
                matches!(
                    a.open(&k, &n, b"", &vec![0u8; short]),
                    Err(Error::InvalidLength { .. })
                ),
                "ct {short}"
            );
        }
    }
}
