//! Adapter: libaegis (C, MIT; symbols renamed `nextssl__aegis256x4_aegisc__*`) AEGIS-256X4 -> nextssl `Aead`.
//! Same algorithm and encodings as `aegis256x4`: key 32 bytes, nonce 32 bytes, tag 16 bytes; `seal` returns
//! `ciphertext || tag`. libaegis chooses AES-NI/AVX, NEON, AltiVec or portable code at run time.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};
use zeroize::Zeroize;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 32;
const TAG_LEN: usize = 16;

#[allow(unsafe_code)]
mod ffi {
    extern "C" {
        #[link_name = "nextssl__aegis256x4_aegisc__aegis_init"]
        pub fn aegis_init() -> core::ffi::c_int;
        #[link_name = "nextssl__aegis256x4_aegisc__aegis256x4_encrypt_detached"]
        pub fn encrypt_detached(
            c: *mut u8,
            mac: *mut u8,
            maclen: usize,
            m: *const u8,
            mlen: usize,
            ad: *const u8,
            adlen: usize,
            npub: *const u8,
            k: *const u8,
        ) -> core::ffi::c_int;
        #[link_name = "nextssl__aegis256x4_aegisc__aegis256x4_decrypt_detached"]
        pub fn decrypt_detached(
            m: *mut u8,
            c: *const u8,
            clen: usize,
            mac: *const u8,
            maclen: usize,
            ad: *const u8,
            adlen: usize,
            npub: *const u8,
            k: *const u8,
        ) -> core::ffi::c_int;
    }

    /// Runs libaegis's CPU detection and implementation choice once (its own constructor may not be
    /// linked from a static archive). Returns false when libaegis reports a failure.
    pub fn init() -> bool {
        static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        // SAFETY: aegis_init takes no arguments and only writes libaegis's own static state; OnceLock
        // runs it once, before any other libaegis call of this crate.
        *OK.get_or_init(|| unsafe { aegis_init() } == 0)
    }
}

struct Cipher;

impl Cipher {
    fn check(key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        if ffi::init() {
            Ok(())
        } else {
            Err(Error::Backend("libaegis initialisation failed"))
        }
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

    #[allow(unsafe_code)]
    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        Self::check(key, nonce)?;
        let total = pt.len().checked_add(TAG_LEN).ok_or(Error::InvalidLength {
            what: "plaintext",
            got: pt.len(),
            min: 0,
            max: usize::MAX - TAG_LEN,
        })?;
        let mut out = vec![0u8; total];
        let (c, mac) = out.split_at_mut(pt.len());
        // SAFETY: c has pt.len() bytes and mac TAG_LEN bytes (split of a buffer of pt.len() + TAG_LEN);
        // m/ad point to pt.len()/aad.len() readable bytes; npub and k were checked to be 32 bytes.
        // libaegis reads and writes only within those lengths.
        let rc = unsafe {
            ffi::encrypt_detached(
                c.as_mut_ptr(),
                mac.as_mut_ptr(),
                TAG_LEN,
                pt.as_ptr(),
                pt.len(),
                aad.as_ptr(),
                aad.len(),
                nonce.as_ptr(),
                key.as_bytes().as_ptr(),
            )
        };
        if rc != 0 {
            out.zeroize();
            return Err(Error::Backend("aegis256x4_encrypt_detached"));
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
        Self::check(key, nonce)?;
        Len::range(TAG_LEN, usize::MAX).check("ciphertext", ct.len())?;
        let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
        let mut pt = Zeroizing::new(vec![0u8; body.len()]);
        // SAFETY: pt and body both have body.len() bytes, tag TAG_LEN bytes, aad aad.len() bytes;
        // npub and k were checked to be 32 bytes.
        let rc = unsafe {
            ffi::decrypt_detached(
                pt.as_mut_ptr(),
                body.as_ptr(),
                body.len(),
                tag.as_ptr(),
                TAG_LEN,
                aad.as_ptr(),
                aad.len(),
                nonce.as_ptr(),
                key.as_bytes().as_ptr(),
            )
        };
        if rc != 0 {
            pt.zeroize();
            return Err(Error::AuthenticationFailed);
        }
        Ok(pt)
    }
}

/// Registry constructor. aegis256x4-aegisc takes no parameters.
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

    #[test]
    fn sizes_match_metadata() {
        let s = Cipher.sizes();
        assert_eq!(s.key, Some(Len::fixed(KEY_LEN)));
        assert_eq!(s.nonce, Some(Len::fixed(NONCE_LEN)));
        assert_eq!(s.tag, Some(Len::fixed(TAG_LEN)));
    }

    #[test]
    fn all_kat_files() {
        let a = new(&Params::new()).unwrap();
        let (mut n, mut bad) = (0, 0);
        for file in ["draft-aegis.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "aegis256x4-aegisc");
            for (i, v) in doc["vectors"].as_array().unwrap().iter().enumerate() {
                let id = v["id"].as_str().unwrap();
                let k = key(&unhex(v["key_hex"].as_str().unwrap()));
                let nonce = unhex(v["nonce_hex"].as_str().unwrap());
                let aad = unhex(v["aad_hex"].as_str().unwrap());
                let pt = unhex(v["pt_hex"].as_str().unwrap());
                let ct = unhex(v["ct_hex"].as_str().unwrap());
                assert_eq!(
                    a.seal(&k, &nonce, &aad, &pt).unwrap(),
                    ct,
                    "seal {file}/{id}"
                );
                assert_eq!(
                    &a.open(&k, &nonce, &aad, &ct).unwrap()[..],
                    &pt[..],
                    "open {file}/{id}"
                );
                if i < 12 {
                    for pos in 0..ct.len() {
                        let mut t = ct.clone();
                        t[pos] ^= 1;
                        assert_eq!(
                            a.open(&k, &nonce, &aad, &t).unwrap_err(),
                            Error::AuthenticationFailed,
                            "bitflip {pos} accepted {file}/{id}"
                        );
                    }
                    let mut bad_aad = aad.clone();
                    bad_aad.push(0);
                    assert_eq!(
                        a.open(&k, &nonce, &bad_aad, &ct).unwrap_err(),
                        Error::AuthenticationFailed
                    );
                }
                n += 1;
            }
            for v in doc["invalid"].as_array().into_iter().flatten() {
                let id = v["id"].as_str().unwrap();
                let k = key(&unhex(v["key_hex"].as_str().unwrap()));
                let nonce = unhex(v["nonce_hex"].as_str().unwrap());
                let aad = unhex(v["aad_hex"].as_str().unwrap());
                let ct = unhex(v["ct_hex"].as_str().unwrap());
                assert!(
                    a.open(&k, &nonce, &aad, &ct).is_err(),
                    "invalid accepted {file}/{id}"
                );
                bad += 1;
            }
        }
        assert!(n >= 2, "too few KATs ran: {n}");
        eprintln!("KAT vectors: {n} valid, {bad} invalid");
    }

    #[test]
    fn rejects_bad_lengths() {
        let a = new(&Params::new()).unwrap();
        let k = key(&[1u8; KEY_LEN]);
        let nonce = [2u8; NONCE_LEN];
        for bad in [0usize, 1, KEY_LEN - 1, KEY_LEN + 1] {
            let r = a.seal(&key(&vec![1u8; bad]), &nonce, b"", b"x");
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "key {bad}");
        }
        let r = a.seal(&k, &[2u8; NONCE_LEN + 1], b"", b"x");
        assert!(matches!(r, Err(Error::InvalidLength { .. })), "long nonce");
        if NONCE_LEN > 0 {
            let mut short = nonce.to_vec();
            short.pop();
            let r = a.seal(&k, &short, b"", b"x");
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "short nonce");
        }

        let r = a.open(&k, &nonce, b"", &[0u8; TAG_LEN - 1]);
        assert!(
            matches!(r, Err(Error::InvalidLength { .. })),
            "ct shorter than tag"
        );
    }

    /// Same output as the aegis256x4 crate (pure-Rust build of the same algorithm) for every length class:
    /// empty, partial block, exact blocks, large; with and without associated data; tampering refused.
    #[test]
    fn equals_aegis256x4_crate() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_aegis256x4::new(&Params::new()).unwrap();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let lens = [
            0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 1000, 4096, 65_537,
        ];
        for (i, &plen) in lens.iter().chain([0usize; 40].iter()).enumerate() {
            let plen = if i < lens.len() {
                plen
            } else {
                (next() % 3000) as usize
            };
            let alen = [0usize, 1, 16, 33, 200][i % 5];
            let mut buf = |n: usize| (0..n).map(|_| next() as u8).collect::<Vec<u8>>();
            let k = key(&buf(KEY_LEN));
            let nonce = buf(NONCE_LEN);
            let aad = buf(alen);
            let pt = buf(plen);
            let c1 = fast.seal(&k, &nonce, &aad, &pt).unwrap();
            let c2 = reference.seal(&k, &nonce, &aad, &pt).unwrap();
            assert_eq!(c1, c2, "seal differs: pt {plen}, aad {alen}");
            assert_eq!(&fast.open(&k, &nonce, &aad, &c2).unwrap()[..], &pt[..]);
            assert_eq!(&reference.open(&k, &nonce, &aad, &c1).unwrap()[..], &pt[..]);
            let mut t = c1.clone();
            let pos = (next() as usize) % t.len();
            t[pos] ^= 0x80;
            assert_eq!(
                fast.open(&k, &nonce, &aad, &t).unwrap_err(),
                Error::AuthenticationFailed
            );
        }
    }
}
