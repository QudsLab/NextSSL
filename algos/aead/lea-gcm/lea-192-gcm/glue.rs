//! Adapter: Crypto++ GCM<LEA> (verbatim Crypto++, namespace renamed) -> nextssl `Aead` (lea-192-gcm).
//! Key 24 bytes, nonce 12 bytes, tag 16 bytes. Output of `seal` is `ciphertext || tag`.
//! Generated wiring, no crypto logic. Not yet compiled. Lengths are validated here; nothing is truncated.

use core::ffi::c_int;
use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_LEN: usize = 24;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Largest message and AAD accepted (explicit `InvalidLength` above; also valid on 32-bit targets).
const DATA_MAX: usize = 1 << 30;

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__lea_192_gcm__seal"]
        fn seal(
            key: *const u8,
            keylen: usize,
            nonce: *const u8,
            nlen: usize,
            aad: *const u8,
            alen: usize,
            pt: *const u8,
            ptlen: usize,
            out: *mut u8,
            tag: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__lea_192_gcm__open"]
        fn open(
            key: *const u8,
            keylen: usize,
            nonce: *const u8,
            nlen: usize,
            aad: *const u8,
            alen: usize,
            ct: *const u8,
            ctlen: usize,
            tag: *const u8,
            out: *mut u8,
        ) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn seal_into(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        pt: &[u8],
        out: &mut [u8],
        tag: &mut [u8],
    ) -> c_int {
        assert!(out.len() == pt.len() && tag.len() == TAG_LEN);
        // SAFETY: every pointer comes from a valid slice used only for its length; out has pt.len() bytes and
        // tag 16; no pointer is kept; C++ exceptions are caught in the shim.
        unsafe {
            seal(
                key.as_ptr(),
                key.len(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                pt.as_ptr(),
                pt.len(),
                out.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn open_into(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8],
        out: &mut [u8],
    ) -> c_int {
        assert!(out.len() == ct.len() && tag.len() == TAG_LEN);
        // SAFETY: as in seal_into; out has ct.len() bytes and tag is 16 bytes.
        unsafe {
            open(
                key.as_ptr(),
                key.len(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                ct.as_ptr(),
                ct.len(),
                tag.as_ptr(),
                out.as_mut_ptr(),
            )
        }
    }
}

struct Cipher;

impl Cipher {
    fn check(key: &SymmetricKey, nonce: &[u8], aad: &[u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        Len::range(0, DATA_MAX).check("aad", aad.len())
    }
}

impl Aead for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        Self::check(key, nonce, aad)?;
        Len::range(0, DATA_MAX).check("plaintext", pt.len())?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(pt.len() + TAG_LEN)
            .map_err(|_| Error::Backend("allocation failed"))?;
        buf.resize(pt.len() + TAG_LEN, 0);
        let (out, tag) = buf.split_at_mut(pt.len());
        if ffi::seal_into(key.as_bytes(), nonce, aad, pt, out, tag) != 0 {
            return Err(Error::Backend("crypto++ GCM<LEA> seal"));
        }
        Ok(buf)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        Self::check(key, nonce, aad)?;
        Len::range(TAG_LEN, DATA_MAX + TAG_LEN).check("ciphertext", ct.len())?;
        let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
        let mut out = Zeroizing::new(Vec::new());
        out.try_reserve_exact(body.len())
            .map_err(|_| Error::Backend("allocation failed"))?;
        out.resize(body.len(), 0);
        // `out` is wiped on drop: no unauthenticated plaintext is released.
        match ffi::open_into(key.as_bytes(), nonce, aad, body, tag, &mut out) {
            0 => Ok(out),
            1 => Err(Error::AuthenticationFailed),
            _ => Err(Error::Backend("crypto++ GCM<LEA> open")),
        }
    }
}

/// Registry constructor. lea-192-gcm takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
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

    /// Any-length key, so tests can hand the glue wrong sizes.
    fn key(bytes: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(bytes, Len::range(0, usize::MAX)).unwrap()
    }

    /// Replays every vector in kat/kat.json (the file may hold none yet: tier unverified).
    #[test]
    fn kat_file() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("kat.json");
        let doc: J = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(doc["algorithm"], "lea-192-gcm");
        let a = Cipher;
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let nonce = unhex(v["nonce_hex"].as_str().unwrap());
            let aad = unhex(v["aad_hex"].as_str().unwrap());
            let pt = unhex(v["pt_hex"].as_str().unwrap());
            let ct = unhex(v["ct_hex"].as_str().unwrap());
            assert_eq!(a.seal(&k, &nonce, &aad, &pt).unwrap(), ct);
            assert_eq!(&a.open(&k, &nonce, &aad, &ct).unwrap()[..], &pt[..]);
            n += 1;
        }
        eprintln!("KAT vectors: {n}");
    }

    #[test]
    fn roundtrip_tamper_and_lengths() {
        let a = Cipher;
        let k = key(&[7u8; KEY_LEN]);
        let nonce = [9u8; NONCE_LEN];
        let pt: Vec<u8> = (0..70u8).collect();
        let ct = a.seal(&k, &nonce, b"aad", &pt).unwrap();
        assert_eq!(ct.len(), pt.len() + TAG_LEN);
        assert_eq!(&a.open(&k, &nonce, b"aad", &ct).unwrap()[..], &pt[..]);
        for pos in 0..ct.len() {
            let mut t = ct.clone();
            t[pos] ^= 1;
            assert_eq!(
                a.open(&k, &nonce, b"aad", &t).unwrap_err(),
                Error::AuthenticationFailed
            );
        }
        assert_eq!(
            a.open(&k, &nonce, b"aae", &ct).unwrap_err(),
            Error::AuthenticationFailed
        );
        for bad in [0usize, 1, KEY_LEN - 1, KEY_LEN + 1] {
            assert!(matches!(
                a.seal(&key(&vec![1u8; bad]), &nonce, b"", b"x"),
                Err(Error::InvalidLength { .. })
            ));
        }
        assert!(matches!(
            a.seal(&k, &[2u8; NONCE_LEN + 1], b"", b"x"),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            a.open(&k, &nonce, b"", &ct[..TAG_LEN - 1]),
            Err(Error::InvalidLength { .. })
        ));
        assert_eq!(
            a.open(&k, &nonce, b"", &[0u8; TAG_LEN]).unwrap_err(),
            Error::AuthenticationFailed
        );
    }
}
