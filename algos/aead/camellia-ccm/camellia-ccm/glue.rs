//! Adapter: RustCrypto `ccm` (camellia-ccm) -> nextssl `Aead`.
//! Key 16 bytes, nonce 13 bytes, tag 8 bytes. Output of `seal` is `ciphertext || tag`.

use camellia::Camellia128;
use ccm::aead::{AeadInOut, KeyInit, Nonce};
use ccm::consts::{U13, U8};
use ccm::Ccm;
use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 13;
const TAG_LEN: usize = 8;

fn seal_g<C: AeadInOut + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>> {
    let cipher = C::new_from_slice(key).map_err(|_| Error::Backend("key setup"))?;
    let nonce = Nonce::<C>::try_from(nonce).map_err(|_| Error::Backend("nonce"))?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(pt.len() + TAG_LEN)
        .map_err(|_| Error::Backend("allocation failed"))?;
    buf.extend_from_slice(pt);
    cipher
        .encrypt_in_place(&nonce, aad, &mut buf)
        .map_err(|_| Error::InvalidInput("input too long"))?;
    Ok(buf)
}

fn open_g<C: AeadInOut + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = C::new_from_slice(key).map_err(|_| Error::Backend("key setup"))?;
    let nonce = Nonce::<C>::try_from(nonce).map_err(|_| Error::Backend("nonce"))?;
    let mut buf = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(ct.len())
        .map_err(|_| Error::Backend("allocation failed"))?;
    buf.extend_from_slice(ct);
    // `buf` is wiped on drop: no unauthenticated plaintext is released.
    cipher
        .decrypt_in_place(&nonce, aad, &mut *buf)
        .map_err(|_| Error::AuthenticationFailed)?;
    Ok(buf)
}

struct Cipher;

impl Cipher {
    fn check(key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())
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
        Self::check(key, nonce)?;
        seal_g::<Ccm<Camellia128, U8, U13>>(key.as_bytes(), nonce, aad, pt)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        Self::check(key, nonce)?;
        Len::range(TAG_LEN, usize::MAX).check("ciphertext", ct.len())?;
        open_g::<Ccm<Camellia128, U8, U13>>(key.as_bytes(), nonce, aad, ct)
    }
}

/// Registry constructor. camellia-ccm takes no parameters.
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
        for file in ["rfc5528.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "camellia-ccm");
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
        assert!(n >= 5, "too few KATs ran: {n}");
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

    /// RFC 5528 vectors with a 10-byte tag: the API tag size is 8, so these run against the generic
    /// mode (same crates, same key/nonce sizes) instead of the public `Aead`.
    #[test]
    fn rfc5528_tag10_generic_mode() {
        use ccm::consts::U10;
        type C10 = Ccm<Camellia128, U10, U13>;
        let doc = load("rfc5528.json");
        let list = doc["vectors_tag10"].as_array().unwrap();
        assert_eq!(list.len(), 12);
        for v in list {
            let id = v["id"].as_str().unwrap();
            let k = unhex(v["key_hex"].as_str().unwrap());
            let nonce = unhex(v["nonce_hex"].as_str().unwrap());
            let aad = unhex(v["aad_hex"].as_str().unwrap());
            let pt = unhex(v["pt_hex"].as_str().unwrap());
            let ct = unhex(v["ct_hex"].as_str().unwrap());
            let c = C10::new_from_slice(&k).unwrap();
            let n = Nonce::<C10>::try_from(&nonce[..]).unwrap();
            let mut buf = pt.clone();
            c.encrypt_in_place(&n, &aad, &mut buf).unwrap();
            assert_eq!(buf, ct, "seal {id}");
            c.decrypt_in_place(&n, &aad, &mut buf).unwrap();
            assert_eq!(buf, pt, "open {id}");
        }
    }
}
