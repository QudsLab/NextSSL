//! Adapter: OpenSSL 3.5.6 AES-256-CCM (crypto/modes/ccm128.c over aesni_encrypt and aesni_ccm64_*_blocks of
//! aesni-x86_64.pl; symbols renamed `nextssl__aes_256_ccm_ossl__*`) -> nextssl `Aead`, driven as OpenSSL's AES-NI
//! CCM provider does. Same algorithm and encodings as `aes-256-ccm` (NIST SP 800-38C): key 32 bytes, nonce 12
//! bytes (L = 3, so at most 2^24 - 1 bytes of message), tag 16 bytes; `seal` returns `ciphertext || tag`.
//! Targets other than x86_64, and CPUs without AES-NI, use the aes-256-ccm crate.

use nextssl_core::{Aead, AeadKeyed, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// L = 3: the message length field holds at most 2^24 - 1.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const MSG_MAX: usize = (1 << 24) - 1;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod asm {
    use core::ffi::c_int;
    use zeroize::Zeroize;

    /// OpenSSL's `AES_KEY` (include/openssl/aes.h).
    #[repr(C, align(16))]
    pub struct AesKey {
        rd_key: [u32; 60],
        rounds: c_int,
    }

    impl Drop for AesKey {
        fn drop(&mut self) {
            self.rd_key.zeroize();
            self.rounds = 0;
        }
    }

    extern "C" {
        #[link_name = "nextssl__aes_256_ccm_ossl__nextssl_ossl_aesni_capable"]
        fn aesni_capable() -> c_int;
        #[link_name = "nextssl__aes_256_ccm_ossl__aesni_set_encrypt_key"]
        fn aesni_set_encrypt_key(user_key: *const u8, bits: c_int, key: *mut AesKey) -> c_int;
        #[link_name = "nextssl__aes_256_ccm_ossl__nextssl_ccm_seal"]
        fn ccm_seal(
            ks: *const AesKey,
            nonce: *const u8,
            aad: *const u8,
            alen: usize,
            inp: *const u8,
            out: *mut u8,
            len: usize,
            tag: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__aes_256_ccm_ossl__nextssl_ccm_open"]
        fn ccm_open(
            ks: *const AesKey,
            nonce: *const u8,
            aad: *const u8,
            alen: usize,
            inp: *const u8,
            out: *mut u8,
            len: usize,
            tag: *const u8,
        ) -> c_int;
    }

    /// OpenSSL's AESNI_CAPABLE, probed once.
    pub fn capable() -> bool {
        static C: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        // SAFETY: no arguments; runs OpenSSL's CPUID probe and reads its result.
        *C.get_or_init(|| unsafe { aesni_capable() != 0 })
    }

    /// AES-256 encryption key schedule of a 32-byte key (CCM uses only the forward cipher).
    pub fn schedule(key: &[u8; 32]) -> Box<AesKey> {
        let mut k = Box::new(AesKey {
            rd_key: [0; 60],
            rounds: 0,
        });
        // SAFETY: 32 readable key bytes (bits = 256) and a writable AES_KEY; the call fails only for a null
        // pointer or another bit count.
        let rc = unsafe { aesni_set_encrypt_key(key.as_ptr(), 256, &mut *k) };
        assert_eq!(rc, 0);
        k
    }

    /// Encrypts `buf[..len]` in place and writes the tag to `buf[len..len + 16]`. `buf.len() == len + 16`,
    /// `len <= MSG_MAX` (checked by the caller).
    pub fn seal(k: &AesKey, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> bool {
        let len = buf.len() - super::TAG_LEN;
        let p = buf.as_mut_ptr();
        // SAFETY: nonce is 12 bytes; aad is aad.len() readable bytes; p points to len + 16 writable bytes: the
        // message is read and written in place (ccm128.c and aesni_ccm64_encrypt_blocks allow in == out) and the
        // tag goes to the last 16. k is an AES-NI encryption schedule.
        unsafe {
            ccm_seal(
                k,
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                p,
                p,
                len,
                p.add(len),
            ) == 0
        }
    }

    /// Decrypts `ct[..len]` into `out` (`out.len() == len`) when `ct[len..]` (16 bytes) authenticates; otherwise
    /// returns false and `out` is wiped.
    pub fn open(k: &AesKey, nonce: &[u8; 12], aad: &[u8], ct: &[u8], out: &mut [u8]) -> bool {
        let len = out.len();
        debug_assert_eq!(ct.len(), len + super::TAG_LEN);
        // SAFETY: nonce is 12 bytes; aad, ct are readable for their lengths; out has len writable bytes and does
        // not overlap ct; the tag is ct[len..len + 16]. The C side wipes out when the tag does not match.
        unsafe {
            ccm_open(
                k,
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                ct.as_ptr(),
                out.as_mut_ptr(),
                len,
                ct.as_ptr().add(len),
            ) == 0
        }
    }
}

/// The aes-256-ccm crate, made once (targets or CPUs without the assembly).
fn portable() -> Result<&'static dyn Aead> {
    static P: std::sync::OnceLock<Box<dyn Aead>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_aes_256_ccm::new(&Params::new())?);
    }
    P.get().map(|b| &**b).ok_or(Error::Backend("aes-256-ccm"))
}

fn check_key(key: &SymmetricKey) -> Result<()> {
    Len::fixed(KEY_LEN).check("key", key.len())
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn nonce_of(nonce: &[u8]) -> Result<[u8; NONCE_LEN]> {
    Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(nonce);
    Ok(n)
}

/// A key bound to the assembly, or to the portable crate.
enum Bound {
    #[cfg(target_arch = "x86_64")]
    Asm(Box<asm::AesKey>),
    Portable(Box<dyn AeadKeyed>),
}

fn bind(key: &SymmetricKey) -> Result<Bound> {
    check_key(key)?;
    #[cfg(target_arch = "x86_64")]
    if asm::capable() {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        k.copy_from_slice(key.as_bytes());
        return Ok(Bound::Asm(asm::schedule(&k)));
    }
    Ok(Bound::Portable(portable()?.with_key(key)?))
}

impl AeadKeyed for Bound {
    fn seal(&self, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(_) => {
                let mut buf = Vec::new();
                buf.try_reserve_exact(pt.len() + TAG_LEN)
                    .map_err(|_| Error::Backend("allocation failed"))?;
                buf.extend_from_slice(pt);
                self.seal_in_place(nonce, aad, &mut buf)?;
                Ok(buf)
            }
            Bound::Portable(p) => p.seal(nonce, aad, pt),
        }
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(k) => {
                let n = nonce_of(nonce)?;
                Len::range(TAG_LEN, usize::MAX).check("ciphertext", ct.len())?;
                let len = ct.len() - TAG_LEN;
                if len > MSG_MAX {
                    // The aes-256-ccm crate reports this as a failed decryption too.
                    return Err(Error::AuthenticationFailed);
                }
                let mut out = Zeroizing::new(vec![0u8; len]);
                if asm::open(k, &n, aad, ct, &mut out) {
                    Ok(out)
                } else {
                    Err(Error::AuthenticationFailed)
                }
            }
            Bound::Portable(p) => p.open(nonce, aad, ct),
        }
    }

    fn seal_in_place(&self, nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(k) => {
                let n = nonce_of(nonce)?;
                if buf.len() > MSG_MAX {
                    return Err(Error::InvalidInput("input too long"));
                }
                buf.try_reserve_exact(TAG_LEN)
                    .map_err(|_| Error::Backend("allocation failed"))?;
                let len = buf.len();
                buf.resize(len + TAG_LEN, 0);
                if asm::seal(k, &n, aad, buf) {
                    Ok(())
                } else {
                    buf.truncate(len);
                    Err(Error::Backend("aes-256-ccm"))
                }
            }
            Bound::Portable(p) => p.seal_in_place(nonce, aad, buf),
        }
    }
}

struct Cipher;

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
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        bind(key)?.seal(nonce, aad, pt)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        Len::range(TAG_LEN, usize::MAX).check("ciphertext", ct.len())?;
        bind(key)?.open(nonce, aad, ct)
    }

    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn AeadKeyed + 'a>> {
        Ok(Box::new(bind(key)?))
    }
}

/// Registry constructor. aes-256-ccm-ossl takes no parameters.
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
            assert_eq!(doc["algorithm"], "aes-256-ccm-ossl");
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

    /// Same output as the aes-256-ccm crate around the block and AAD-encoding limits, keyed and in place; every
    /// tampered byte is refused, and the 2^24 - 1 message limit gives the same answer on both sides.
    #[test]
    fn equals_aes_256_ccm_crate() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_aes_256_ccm::new(&Params::new()).unwrap();
        let data: Vec<u8> = (0..70_000u32).map(|i| (i * 29 + 11) as u8).collect();
        let k = key(&data[1000..1032]);
        let nonce = &data[2000..2012];
        let kd = fast.with_key(&k).unwrap();
        for alen in [0usize, 1, 14, 15, 16, 17, 65_279, 65_280] {
            let aad = &data[..alen];
            for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 255, 1000, 16_384] {
                let pt = &data[3..3 + len];
                let want = reference.seal(&k, nonce, aad, pt).unwrap();
                assert_eq!(fast.seal(&k, nonce, aad, pt).unwrap(), want, "{alen}/{len}");
                assert_eq!(kd.seal(nonce, aad, pt).unwrap(), want, "keyed {alen}/{len}");
                let mut b = pt.to_vec();
                kd.seal_in_place(nonce, aad, &mut b).unwrap();
                assert_eq!(b, want, "in place {alen}/{len}");
                assert_eq!(&kd.open(nonce, aad, &want).unwrap()[..], pt);
                assert_eq!(&fast.open(&k, nonce, aad, &want).unwrap()[..], pt);
                if alen < 20 && len < 40 {
                    for i in 0..want.len() {
                        let mut bad = want.clone();
                        bad[i] ^= 0x04;
                        assert!(matches!(
                            fast.open(&k, nonce, aad, &bad),
                            Err(Error::AuthenticationFailed)
                        ));
                    }
                }
            }
        }
        let big = vec![7u8; MSG_MAX + 1];
        let r = reference.seal(&k, nonce, b"", &big).is_err();
        assert_eq!(fast.seal(&k, nonce, b"", &big).is_err(), r, "length limit");
        assert!(r, "reference accepts more than 2^24 - 1 bytes");
        let ok = vec![7u8; MSG_MAX];
        assert_eq!(
            fast.seal(&k, nonce, b"", &ok).unwrap(),
            reference.seal(&k, nonce, b"", &ok).unwrap()
        );
    }
}
