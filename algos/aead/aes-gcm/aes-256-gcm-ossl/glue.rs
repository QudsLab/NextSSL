//! Adapter: OpenSSL 3.5.6 AES-256-GCM with AVX-512 VAES + VPCLMULQDQ (the provider's
//! cipher_aes_gcm_hw_vaes_avx512.inc over aes-gcm-avx512.pl; symbols renamed `nextssl__aes_256_gcm_ossl__*`) ->
//! nextssl `Aead`. Same algorithm and encodings as `aes-256-gcm` (NIST SP 800-38D): key 32 bytes, nonce 12 bytes,
//! tag 16 bytes; `seal` returns `ciphertext || tag`.
//!
//! Size split: below [`OSSL_MIN`] bytes of text, and on CPUs without AVX-512 VAES/VPCLMULQDQ or targets other
//! than x86_64, the aes-256-gcm-ring crate does the work (ring's AVX2 code has the lower fixed cost per message;
//! OpenSSL's 512-bit code is faster on long texts). Both paths are checked against the same KAT files and against
//! the aes-256-gcm crate.

use nextssl_core::{Aead, AeadKeyed, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// NIST SP 800-38D: at most 2^39 - 256 bits (2^36 - 32 bytes) of text.
#[cfg(target_arch = "x86_64")]
const MAX_TEXT: u64 = (1u64 << 36) - 32;
/// Texts from this length on use OpenSSL's AVX-512 code (when the CPU has it); shorter ones the ring crate.
pub const OSSL_MIN: usize = 8192;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod asm {
    use core::ffi::c_int;

    extern "C" {
        #[link_name = "nextssl__aes_256_gcm_ossl__nextssl_ossl_gcm_capable"]
        fn gcm_capable() -> c_int;
        #[link_name = "nextssl__aes_256_gcm_ossl__nextssl_ossl_gcm_ctx_size"]
        fn gcm_ctx_size() -> usize;
        #[link_name = "nextssl__aes_256_gcm_ossl__nextssl_ossl_gcm_setkey"]
        fn gcm_setkey(ctx: *mut u8, key: *const u8, keylen: usize);
        #[link_name = "nextssl__aes_256_gcm_ossl__nextssl_ossl_gcm"]
        fn gcm(
            keyed: *const u8,
            enc: c_int,
            iv: *const u8,
            aad: *const u8,
            aadlen: usize,
            inp: *const u8,
            out: *mut u8,
            len: usize,
            tag: *mut u8,
        ) -> c_int;
    }

    /// OpenSSL's AVX512F + VAES + VPCLMULQDQ test, probed once.
    pub fn capable() -> bool {
        static C: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        // SAFETY: no arguments; runs OpenSSL's CPUID probe and reads its result.
        *C.get_or_init(|| unsafe { gcm_capable() != 0 })
    }

    #[derive(Clone, Copy)]
    #[repr(C, align(64))]
    struct Chunk([u8; 64]);

    /// OpenSSL's keyed PROV_AES_GCM_CTX (AES key schedule, hash key powers), 64-byte aligned, wiped on drop.
    pub struct KeyCtx(Vec<Chunk>);

    impl Drop for KeyCtx {
        fn drop(&mut self) {
            for c in self.0.iter_mut() {
                nextssl_core::Zeroize::zeroize(&mut c.0);
            }
        }
    }

    /// Key set-up for a 32-byte key. Only call when [`capable`].
    pub fn setkey(key: &[u8; 32]) -> KeyCtx {
        // SAFETY: no arguments; returns sizeof(PROV_AES_GCM_CTX).
        let size = unsafe { gcm_ctx_size() };
        let mut k = KeyCtx(vec![Chunk([0; 64]); size.div_ceil(64)]);
        // SAFETY: k holds at least size writable bytes, 64-byte aligned; key is 32 readable bytes (keylen 32).
        unsafe { gcm_setkey(k.0.as_mut_ptr().cast(), key.as_ptr(), 32) };
        k
    }

    /// One message in place on a copy of `k`: enc = true encrypts `data` and writes `tag`; enc = false decrypts
    /// and returns false when `tag` does not match (the caller wipes `data`).
    pub fn run(
        k: &KeyCtx,
        enc: bool,
        iv: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8; 16],
    ) -> bool {
        let p = data.as_mut_ptr();
        // SAFETY: k is a context from gcm_setkey (only read: the C side works on its own copy); iv 12 and tag 16
        // bytes; aad is aad.len() readable bytes; p is data.len() bytes read and written in place (OpenSSL's GCM
        // allows in == out). Lengths are within GCM's limits (checked by the caller). No pointer is kept.
        unsafe {
            gcm(
                k.0.as_ptr().cast(),
                c_int::from(enc),
                iv.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                p,
                p,
                data.len(),
                tag.as_mut_ptr(),
            ) == 1
        }
    }
}

struct Cipher;

fn key_bytes(key: &SymmetricKey) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    Len::fixed(KEY_LEN).check("key", key.len())?;
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    k.copy_from_slice(key.as_bytes());
    Ok(k)
}

#[cfg(target_arch = "x86_64")]
fn nonce_bytes(nonce: &[u8]) -> Result<[u8; NONCE_LEN]> {
    Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(nonce);
    Ok(n)
}

#[cfg(target_arch = "x86_64")]
fn check_text(len: usize) -> Result<()> {
    if len as u64 > MAX_TEXT {
        return Err(Error::InvalidInput("aes-256-gcm: input too long"));
    }
    Ok(())
}

/// The aes-256-gcm-ring crate, made once.
fn ring() -> Result<&'static dyn Aead> {
    static P: std::sync::OnceLock<Box<dyn Aead>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_aes_256_gcm_ring::new(&Params::new())?);
    }
    P.get()
        .map(|b| &**b)
        .ok_or(Error::Backend("aes-256-gcm-ring"))
}

/// True when OpenSSL's AVX-512 code handles a text of `len` bytes (length first: the cheap test).
#[cfg(target_arch = "x86_64")]
fn use_ossl(len: usize) -> bool {
    len >= OSSL_MIN && asm::capable()
}

/// Encrypts `buf` in place and appends the tag.
#[cfg(target_arch = "x86_64")]
fn ossl_seal_vec(k: &asm::KeyCtx, nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
    let n = nonce_bytes(nonce)?;
    check_text(buf.len())?;
    buf.try_reserve_exact(TAG_LEN)
        .map_err(|_| Error::Backend("allocation failed"))?;
    let mut tag = [0u8; TAG_LEN];
    if !asm::run(k, true, &n, aad, &mut buf[..], &mut tag) {
        return Err(Error::Backend("aes-256-gcm encryption"));
    }
    buf.extend_from_slice(&tag);
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn ossl_seal(k: &asm::KeyCtx, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(pt.len() + TAG_LEN)
        .map_err(|_| Error::Backend("allocation failed"))?;
    buf.extend_from_slice(pt);
    ossl_seal_vec(k, nonce, aad, &mut buf)?;
    Ok(buf)
}

#[cfg(target_arch = "x86_64")]
fn ossl_open(k: &asm::KeyCtx, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let n = nonce_bytes(nonce)?;
    Len::range(TAG_LEN, usize::MAX).check("ciphertext", ct.len())?;
    let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
    check_text(body.len())?;
    let mut t = [0u8; TAG_LEN];
    t.copy_from_slice(tag);
    let mut buf = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(body.len())
        .map_err(|_| Error::Backend("allocation failed"))?;
    buf.extend_from_slice(body);
    if !asm::run(k, false, &n, aad, &mut buf[..], &mut t) {
        // `buf` is wiped on drop: no unauthenticated plaintext is released.
        return Err(Error::AuthenticationFailed);
    }
    Ok(buf)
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
        #[cfg(target_arch = "x86_64")]
        if use_ossl(pt.len()) {
            return ossl_seal(&asm::setkey(&*key_bytes(key)?), nonce, aad, pt);
        }
        ring()?.seal(key, nonce, aad, pt)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        #[cfg(target_arch = "x86_64")]
        if use_ossl(ct.len().saturating_sub(TAG_LEN)) {
            return ossl_open(&asm::setkey(&*key_bytes(key)?), nonce, aad, ct);
        }
        ring()?.open(key, nonce, aad, ct)
    }

    /// Both key set-ups are done once: ring's key object, and OpenSSL's context when the CPU has AVX-512 VAES.
    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn AeadKeyed + 'a>> {
        let k = key_bytes(key)?;
        #[cfg(target_arch = "x86_64")]
        let ossl = if asm::capable() {
            Some(asm::setkey(&k))
        } else {
            None
        };
        drop(k);
        Ok(Box::new(Keyed {
            #[cfg(target_arch = "x86_64")]
            ossl,
            ring: ring()?.with_key(key)?,
        }))
    }
}

struct Keyed {
    #[cfg(target_arch = "x86_64")]
    ossl: Option<asm::KeyCtx>,
    ring: Box<dyn AeadKeyed>,
}

impl AeadKeyed for Keyed {
    fn seal(&self, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        #[cfg(target_arch = "x86_64")]
        if let Some(k) = self.ossl.as_ref().filter(|_| use_ossl(pt.len())) {
            return ossl_seal(k, nonce, aad, pt);
        }
        self.ring.seal(nonce, aad, pt)
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        #[cfg(target_arch = "x86_64")]
        if let Some(k) = self
            .ossl
            .as_ref()
            .filter(|_| use_ossl(ct.len().saturating_sub(TAG_LEN)))
        {
            return ossl_open(k, nonce, aad, ct);
        }
        self.ring.open(nonce, aad, ct)
    }

    fn seal_in_place(&self, nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        #[cfg(target_arch = "x86_64")]
        if let Some(k) = self.ossl.as_ref().filter(|_| use_ossl(buf.len())) {
            return ossl_seal_vec(k, nonce, aad, buf);
        }
        self.ring.seal_in_place(nonce, aad, buf)
    }
}

/// Registry constructor. aes-256-gcm-ossl takes no parameters.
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
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"))
    }

    /// Any-length key, so tests can hand the glue wrong sizes.
    fn key(bytes: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(bytes, Len::range(0, usize::MAX)).unwrap()
    }

    fn aead() -> Box<dyn Aead> {
        new(&Params::new()).unwrap()
    }

    fn is_len_err(e: &Error) -> bool {
        matches!(e, Error::InvalidLength { .. })
    }

    #[test]
    fn sizes_match_metadata() {
        let s = aead().sizes();
        assert_eq!(s.key, Some(Len::fixed(KEY_LEN)));
        assert_eq!(s.nonce, Some(Len::fixed(NONCE_LEN)));
        assert_eq!(s.tag, Some(Len::fixed(TAG_LEN)));
    }

    #[test]
    fn official_kats() {
        let a = aead();
        let mut n = 0;
        for file in ["sp800-38d.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "aes-256-gcm-ossl", "{file}");
            for v in doc["vectors"].as_array().unwrap() {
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
                let got = a.open(&k, &nonce, &aad, &ct).unwrap();
                assert_eq!(&got[..], &pt[..], "open {file}/{id}");
                // Any single flipped bit anywhere in ct||tag must be rejected.
                for pos in 0..ct.len() {
                    let mut bad = ct.clone();
                    bad[pos] ^= 0x01;
                    assert_eq!(
                        a.open(&k, &nonce, &aad, &bad).unwrap_err(),
                        Error::AuthenticationFailed,
                        "bitflip at {pos} accepted for {file}/{id}"
                    );
                }
                // Wrong AAD must be rejected.
                let mut bad_aad = aad.clone();
                bad_aad.push(0);
                assert_eq!(
                    a.open(&k, &nonce, &bad_aad, &ct).unwrap_err(),
                    Error::AuthenticationFailed,
                    "{file}/{id}"
                );
                n += 1;
            }
            for v in doc["invalid"].as_array().into_iter().flatten() {
                let id = v["id"].as_str().unwrap();
                let k = key(&unhex(v["key_hex"].as_str().unwrap()));
                let nonce = unhex(v["nonce_hex"].as_str().unwrap());
                let aad = unhex(v["aad_hex"].as_str().unwrap());
                let ct = unhex(v["ct_hex"].as_str().unwrap());
                assert_eq!(
                    a.open(&k, &nonce, &aad, &ct).unwrap_err(),
                    Error::AuthenticationFailed,
                    "invalid vector accepted: {file}/{id}"
                );
                n += 1;
            }
        }
        assert!(n >= 60, "suspiciously few official vectors ran: {n}");
        eprintln!("official KAT vectors run: {n}");
    }

    #[test]
    fn wycheproof() {
        let a = aead();
        let doc = load("wycheproof_aes_gcm_test.json");
        let (mut valid, mut invalid, mut wrong_size) = (0usize, 0usize, 0usize);
        for g in doc["testGroups"].as_array().unwrap() {
            for t in g["tests"].as_array().unwrap() {
                let tc = t["tcId"].as_u64().unwrap();
                let k = key(&unhex(t["key"].as_str().unwrap()));
                let nonce = unhex(t["iv"].as_str().unwrap());
                let aad = unhex(t["aad"].as_str().unwrap());
                let msg = unhex(t["msg"].as_str().unwrap());
                let mut ct_tag = unhex(t["ct"].as_str().unwrap());
                let tag = unhex(t["tag"].as_str().unwrap());
                ct_tag.extend_from_slice(&tag);
                let ctx = format!("wycheproof tcId {tc}");

                if k.len() != KEY_LEN || nonce.len() != NONCE_LEN || tag.len() != TAG_LEN {
                    // Sizes this algorithm does not offer: explicit error, never a fallback.
                    if k.len() != KEY_LEN || nonce.len() != NONCE_LEN {
                        assert!(
                            is_len_err(&a.seal(&k, &nonce, &aad, &msg).unwrap_err()),
                            "{ctx}"
                        );
                        assert!(
                            is_len_err(&a.open(&k, &nonce, &aad, &ct_tag).unwrap_err()),
                            "{ctx}"
                        );
                    } else {
                        // Shorter/longer tag: ct||tag has the wrong shape, must not authenticate.
                        assert!(a.open(&k, &nonce, &aad, &ct_tag).is_err(), "{ctx}");
                    }
                    wrong_size += 1;
                    continue;
                }
                match t["result"].as_str().unwrap() {
                    "valid" => {
                        assert_eq!(
                            a.seal(&k, &nonce, &aad, &msg).unwrap(),
                            ct_tag,
                            "seal {ctx}"
                        );
                        let got = a.open(&k, &nonce, &aad, &ct_tag).unwrap();
                        assert_eq!(&got[..], &msg[..], "open {ctx}");
                        valid += 1;
                    }
                    "invalid" => {
                        assert_eq!(
                            a.open(&k, &nonce, &aad, &ct_tag).unwrap_err(),
                            Error::AuthenticationFailed,
                            "invalid case accepted: {ctx}"
                        );
                        invalid += 1;
                    }
                    other => panic!("{ctx}: unexpected result {other:?}"),
                }
            }
        }
        let total = doc["numberOfTests"].as_u64().unwrap() as usize;
        assert_eq!(
            valid + invalid + wrong_size,
            total,
            "not every Wycheproof case ran"
        );
        assert!(valid > 0 && invalid > 0);
        eprintln!("wycheproof: total {total}, valid {valid}, invalid rejected {invalid}, unsupported-size rejected {wrong_size}");
    }

    #[test]
    fn rejects_bad_lengths_and_short_ciphertext() {
        let a = aead();
        let k = key(&[7u8; KEY_LEN]);
        let nonce = [1u8; NONCE_LEN];
        for bad_key in [0usize, KEY_LEN - 1, KEY_LEN + 1] {
            let bk = key(&vec![7u8; bad_key]);
            assert!(is_len_err(&a.seal(&bk, &nonce, b"", b"x").unwrap_err()));
            assert!(is_len_err(
                &a.open(&bk, &nonce, b"", &[0u8; 32]).unwrap_err()
            ));
        }
        for bad_nonce in [0usize, NONCE_LEN - 1, NONCE_LEN + 1] {
            let bn = vec![1u8; bad_nonce];
            assert!(is_len_err(&a.seal(&k, &bn, b"", b"x").unwrap_err()));
            assert!(is_len_err(&a.open(&k, &bn, b"", &[0u8; 32]).unwrap_err()));
        }
        for short in 0..TAG_LEN {
            assert!(is_len_err(
                &a.open(&k, &nonce, b"", &vec![0u8; short]).unwrap_err()
            ));
        }
        // Empty plaintext round-trips, output is exactly the tag.
        let sealed = a.seal(&k, &nonce, b"aad", b"").unwrap();
        assert_eq!(sealed.len(), TAG_LEN);
        assert!(a.open(&k, &nonce, b"aad", &sealed).unwrap().is_empty());
    }

    /// Same output as the aes-256-gcm crate for every length class, with and without associated data;
    /// each side opens the other's ciphertext; tampering is refused.
    #[test]
    fn equals_aes_256_gcm_crate() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_aes_256_gcm::new(&Params::new()).unwrap();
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

    /// Every KAT vector (SP 800-38D file and Wycheproof) straight through OpenSSL's AVX-512 path, whatever its
    /// length, so that path is checked against published vectors and not only against the other crates.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn kats_through_openssl_path() {
        if !asm::capable() {
            eprintln!("CPU without AVX-512 VAES/VPCLMULQDQ: OpenSSL path not run here");
            return;
        }
        let mut n = 0;
        let doc = load("sp800-38d.json");
        for v in doc["vectors"].as_array().unwrap() {
            let get = |f: &str| unhex(v[f].as_str().unwrap());
            let k = asm::setkey(&get("key_hex")[..].try_into().unwrap());
            let (nonce, aad, pt, ct) = (
                get("nonce_hex"),
                get("aad_hex"),
                get("pt_hex"),
                get("ct_hex"),
            );
            assert_eq!(ossl_seal(&k, &nonce, &aad, &pt).unwrap(), ct, "{}", v["id"]);
            assert_eq!(&ossl_open(&k, &nonce, &aad, &ct).unwrap()[..], &pt[..]);
            for pos in 0..ct.len() {
                let mut bad = ct.clone();
                bad[pos] ^= 0x01;
                assert_eq!(
                    ossl_open(&k, &nonce, &aad, &bad).unwrap_err(),
                    Error::AuthenticationFailed
                );
            }
            n += 1;
        }
        for v in doc["invalid"].as_array().into_iter().flatten() {
            let get = |f: &str| unhex(v[f].as_str().unwrap());
            let k = asm::setkey(&get("key_hex")[..].try_into().unwrap());
            let (nonce, aad, ct) = (get("nonce_hex"), get("aad_hex"), get("ct_hex"));
            assert_eq!(
                ossl_open(&k, &nonce, &aad, &ct).unwrap_err(),
                Error::AuthenticationFailed,
                "{}",
                v["id"]
            );
            n += 1;
        }
        let doc = load("wycheproof_aes_gcm_test.json");
        for g in doc["testGroups"].as_array().unwrap() {
            for t in g["tests"].as_array().unwrap() {
                let get = |f: &str| unhex(t[f].as_str().unwrap());
                let (kb, iv, aad, msg, tag) =
                    (get("key"), get("iv"), get("aad"), get("msg"), get("tag"));
                if kb.len() != KEY_LEN || iv.len() != NONCE_LEN || tag.len() != TAG_LEN {
                    continue;
                }
                let k = asm::setkey(&kb[..].try_into().unwrap());
                let mut ct = get("ct");
                ct.extend_from_slice(&tag);
                if t["result"] == "valid" {
                    assert_eq!(
                        ossl_seal(&k, &iv, &aad, &msg).unwrap(),
                        ct,
                        "tcId {}",
                        t["tcId"]
                    );
                    assert_eq!(&ossl_open(&k, &iv, &aad, &ct).unwrap()[..], &msg[..]);
                } else {
                    assert_eq!(
                        ossl_open(&k, &iv, &aad, &ct).unwrap_err(),
                        Error::AuthenticationFailed,
                        "tcId {}",
                        t["tcId"]
                    );
                }
                n += 1;
            }
        }
        assert!(n > 100, "too few vectors: {n}");
        eprintln!("OpenSSL path: {n} vectors");
    }

    /// Both paths around the split give the aes-256-gcm crate's output; tampering is refused on both.
    #[test]
    fn split_paths_equal_reference() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_aes_256_gcm::new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[0x24u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        let kd = fast.with_key(&k).unwrap();
        for (len, alen) in [
            (OSSL_MIN - 1, 0usize),
            (OSSL_MIN, 1),
            (OSSL_MIN + 1, 17),
            (3 * OSSL_MIN + 7, 300),
            (1 << 20, 64),
        ] {
            let pt: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let aad: Vec<u8> = (0..alen).map(|i| (i % 7) as u8).collect();
            let want = reference.seal(&k, &[9u8; NONCE_LEN], &aad, &pt).unwrap();
            assert_eq!(
                fast.seal(&k, &[9u8; NONCE_LEN], &aad, &pt).unwrap(),
                want,
                "{len}"
            );
            assert_eq!(
                kd.seal(&[9u8; NONCE_LEN], &aad, &pt).unwrap(),
                want,
                "keyed {len}"
            );
            let mut b = pt.clone();
            kd.seal_in_place(&[9u8; NONCE_LEN], &aad, &mut b).unwrap();
            assert_eq!(b, want, "in place {len}");
            assert_eq!(
                &kd.open(&[9u8; NONCE_LEN], &aad, &want).unwrap()[..],
                &pt[..]
            );
            assert_eq!(
                &fast.open(&k, &[9u8; NONCE_LEN], &aad, &want).unwrap()[..],
                &pt[..]
            );
            let mut t = want.clone();
            t[len / 2] ^= 1;
            assert_eq!(
                kd.open(&[9u8; NONCE_LEN], &aad, &t).unwrap_err(),
                Error::AuthenticationFailed
            );
            let mut t = want.clone();
            *t.last_mut().unwrap() ^= 1;
            assert_eq!(
                fast.open(&k, &[9u8; NONCE_LEN], &aad, &t).unwrap_err(),
                Error::AuthenticationFailed
            );
        }
    }
}
