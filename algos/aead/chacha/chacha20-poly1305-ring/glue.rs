//! Adapter: ring ChaCha20-Poly1305 (BoringSSL/OpenSSL assembly where the CPU has it) -> nextssl `Aead`.
//! Same algorithm and encodings as `chacha20-poly1305`: key 32 bytes, nonce 12 bytes, tag 16 bytes; `seal` returns
//! `ciphertext || tag`.

use nextssl_core::{Aead, AeadKeyed, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

struct Cipher;

impl Cipher {
    fn key(key: &SymmetricKey) -> Result<LessSafeKey> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        let k = UnboundKey::new(&CHACHA20_POLY1305, key.as_bytes())
            .map_err(|_| Error::Backend("chacha20-poly1305 key setup"))?;
        Ok(LessSafeKey::new(k))
    }

    fn nonce(nonce: &[u8]) -> Result<Nonce> {
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        Nonce::try_assume_unique_for_key(nonce)
            .map_err(|_| Error::Backend("chacha20-poly1305 nonce"))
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
        seal_with(&Self::key(key)?, nonce, aad, pt)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        open_with(&Self::key(key)?, nonce, aad, ct)
    }

    /// ring's key object holds the expanded key (and the GHASH table for AES-GCM): built once here.
    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn AeadKeyed + 'a>> {
        Ok(Box::new(Keyed(Self::key(key)?)))
    }
}

struct Keyed(LessSafeKey);

impl AeadKeyed for Keyed {
    fn seal(&self, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        seal_with(&self.0, nonce, aad, pt)
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        open_with(&self.0, nonce, aad, ct)
    }

    fn seal_in_place(&self, nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        let n = Cipher::nonce(nonce)?;
        buf.try_reserve(TAG_LEN)
            .map_err(|_| Error::Backend("allocation failed"))?;
        let tag = self
            .0
            .seal_in_place_separate_tag(n, Aad::from(aad), &mut buf[..])
            .map_err(|_| Error::InvalidInput("chacha20-poly1305: input too long"))?;
        buf.extend_from_slice(tag.as_ref());
        Ok(())
    }
}

fn seal_with(k: &LessSafeKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let n = Cipher::nonce(nonce)?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(pt.len() + TAG_LEN)
        .map_err(|_| Error::Backend("allocation failed"))?;
    buf.extend_from_slice(pt);
    // ring refuses only inputs longer than the algorithm's limit.
    let tag = k
        .seal_in_place_separate_tag(n, Aad::from(aad), &mut buf)
        .map_err(|_| Error::InvalidInput("chacha20-poly1305: input too long"))?;
    buf.extend_from_slice(tag.as_ref());
    Ok(buf)
}

fn open_with(k: &LessSafeKey, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let n = Cipher::nonce(nonce)?;
    Len::range(TAG_LEN, usize::MAX).check("ciphertext", ct.len())?;
    let mut buf = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(ct.len())
        .map_err(|_| Error::Backend("allocation failed"))?;
    buf.extend_from_slice(ct);
    let len = match k.open_in_place(n, Aad::from(aad), &mut buf[..]) {
        Ok(pt) => pt.len(),
        // `buf` is wiped on drop: no unauthenticated plaintext is released.
        Err(_) => return Err(Error::AuthenticationFailed),
    };
    buf.truncate(len);
    Ok(buf)
}

/// Registry constructor. chacha20-poly1305-ring takes no parameters.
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
        for file in ["wycheproof.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "chacha20-poly1305-ring");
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
        assert!(n >= 10, "too few KATs ran: {n}");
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

    /// Same output as the chacha20-poly1305 crate for every length class, with and without associated data;
    /// each side opens the other's ciphertext; tampering is refused.
    #[test]
    fn equals_chacha20_poly1305_crate() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_chacha20_poly1305::new(&Params::new()).unwrap();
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
            let k = SymmetricKey::from_bytes(&buf(KEY_LEN), Len::fixed(KEY_LEN)).unwrap();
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

    /// `with_key` gives the same output as `seal`/`open`, and checks the key length.
    #[test]
    fn with_key_equals_one_shot() {
        let a = new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[7u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        let kd = a.with_key(&k).unwrap();
        for len in [0usize, 1, 16, 100, 4097] {
            let pt = vec![len as u8; len];
            let ct = a.seal(&k, &[3u8; NONCE_LEN], b"ad", &pt).unwrap();
            assert_eq!(kd.seal(&[3u8; NONCE_LEN], b"ad", &pt).unwrap(), ct);
            assert_eq!(
                &kd.open(&[3u8; NONCE_LEN], b"ad", &ct).unwrap()[..],
                &pt[..]
            );
            let mut b = pt.clone();
            kd.seal_in_place(&[3u8; NONCE_LEN], b"ad", &mut b).unwrap();
            assert_eq!(b, ct, "seal_in_place {len}");
        }
        let short = SymmetricKey::from_bytes(&[7u8; 5], Len::fixed(5)).unwrap();
        assert!(matches!(
            a.with_key(&short),
            Err(Error::InvalidLength { .. })
        ));
    }
}
