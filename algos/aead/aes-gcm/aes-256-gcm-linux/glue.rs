//! Adapter: the Linux kernel's AES-GCM assembly for VAES + VPCLMULQDQ + AVX-512
//! (arch/x86/crypto/aes-gcm-vaes-avx512.S; symbols renamed `nextssl__aes_256_gcm_linux__*`) -> nextssl `Aead`. Same
//! algorithm and encodings as `aes-256-gcm` (NIST SP 800-38D): key 32 bytes, nonce 12 bytes, tag 16 bytes; `seal`
//! returns `ciphertext || tag`.
//!
//! The calls follow the order the file documents: key powers once per key, then per message associated data, text
//! and final block (the tag comparison on `open` is the assembly's own constant-time one). CPUs without these
//! instructions and other targets use the aes-256-gcm-ring crate.

use nextssl_core::{Aead, AeadKeyed, Params, Result, Sizes, SymmetricKey, Zeroizing};

#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
#[allow(unsafe_code)]
mod asm {
    use core::arch::x86_64::{__m128i, _mm_add_epi32, _mm_set_epi32};
    use nextssl_algo_aes_256_ctr_ossl::AesKey;
    use zeroize::Zeroize;

    /// The kernel's `struct aes_gcm_key_vaes_avx512` as the assembly reads it: key length in bytes at offset 0,
    /// round keys at 16, sixteen powers of the hash key at 320, then three zero blocks.
    #[repr(C, align(64))]
    pub struct Key {
        len: u32,
        pad0: [u32; 3],
        k: AesKey,
        pad1: [u64; 6],
        h: [u64; 32],
        zero: [u64; 8],
    }

    const _: () = {
        assert!(core::mem::offset_of!(Key, k) == 16);
        assert!(core::mem::offset_of!(Key, h) == 320);
        assert!(core::mem::offset_of!(Key, zero) == 576);
    };

    impl Drop for Key {
        fn drop(&mut self) {
            // AesKey wipes itself.
            // SAFETY: h is 256 bytes, 16-byte aligned (offset 320 of a 64-byte aligned struct); any bytes are valid.
            unsafe { &mut *self.h.as_mut_ptr().cast::<[__m128i; 16]>() }.zeroize();
        }
    }

    type Update =
        unsafe extern "sysv64" fn(*const Key, *const u8, *mut u8, *const u8, *mut u8, i32);

    extern "sysv64" {
        #[link_name = "nextssl__aes_256_gcm_linux__aes_gcm_precompute_vaes_avx512"]
        fn precompute(key: *mut Key);
        #[link_name = "nextssl__aes_256_gcm_linux__aes_gcm_aad_update_vaes_avx512"]
        fn aad_update(key: *const Key, ghash: *mut u8, aad: *const u8, len: i32);
        #[link_name = "nextssl__aes_256_gcm_linux__aes_gcm_enc_update_vaes_avx512"]
        fn enc_update(
            key: *const Key,
            le_ctr: *const u8,
            ghash: *mut u8,
            src: *const u8,
            dst: *mut u8,
            len: i32,
        );
        #[link_name = "nextssl__aes_256_gcm_linux__aes_gcm_dec_update_vaes_avx512"]
        fn dec_update(
            key: *const Key,
            le_ctr: *const u8,
            ghash: *mut u8,
            src: *const u8,
            dst: *mut u8,
            len: i32,
        );
        #[link_name = "nextssl__aes_256_gcm_linux__aes_gcm_enc_final_vaes_avx512"]
        fn enc_final(key: *const Key, le_ctr: *const u8, ghash: *mut u8, aadlen: u64, len: u64);
        #[link_name = "nextssl__aes_256_gcm_linux__aes_gcm_dec_final_vaes_avx512"]
        fn dec_final(
            key: *const Key,
            le_ctr: *const u8,
            ghash: *const u8,
            aadlen: u64,
            len: u64,
            tag: *const u8,
            taglen: i32,
        ) -> u8;
    }

    /// CPUID leaf 7 (EBX, ECX) and whether the OS saves the AVX-512 registers (XCR0 bits 1, 2, 5, 6, 7).
    #[allow(unused_unsafe)]
    fn leaf7() -> (u32, u32, bool) {
        use core::arch::x86_64::{__cpuid, __cpuid_count, _xgetbv};
        #[target_feature(enable = "xsave")]
        unsafe fn xcr0() -> u64 {
            // SAFETY: the caller has checked OSXSAVE.
            unsafe { _xgetbv(0) }
        }
        // SAFETY: CPUID exists on every x86_64 CPU; leaf 7 is read only when leaf 0 reports it, XGETBV only when
        // OSXSAVE (leaf 1 ECX bit 27) is set.
        unsafe {
            if __cpuid(0).eax < 7 || __cpuid(1).ecx & (1 << 27) == 0 {
                return (0, 0, false);
            }
            let l = __cpuid_count(7, 0);
            (l.ebx, l.ecx, xcr0() & 0xe6 == 0xe6)
        }
    }
    /// AES-NI, VAES, VPCLMULQDQ, BMI2 and AVX-512 F/BW/VL, with OS support; probed once.
    pub fn capable() -> bool {
        static C: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *C.get_or_init(|| {
            let (ebx, ecx, zmm) = leaf7();
            let (b, c) = (1 << 8 | 1 << 16 | 1 << 30 | 1 << 31, 1 << 9 | 1 << 10);
            nextssl_algo_aes_256_ctr_ossl::aesni_capable() && zmm && ebx & b == b && ecx & c == c
        })
    }

    impl Key {
        /// A key with nothing set.
        pub const EMPTY: Key = Key {
            len: 32,
            pad0: [0; 3],
            k: AesKey::new(),
            pad1: [0; 6],
            h: [0; 32],
            zero: [0; 8],
        };

        /// Sets the key in place, so that no copy of it is left behind. Only call when [`capable`].
        #[inline]
        pub fn set(&mut self, key: &[u8; 32]) {
            self.k.set_encrypt_key(key);
            // SAFETY: self has the layout the assembly expects (asserted above) and holds an expanded AES-256 key;
            // it writes only the powers and the zero blocks.
            unsafe { precompute(self) };
        }
    }

    /// Longest run given to one assembly call (its lengths are `int`); a multiple of 16.
    pub const CHUNK: usize = 1 << 30;

    /// One message in place. `enc`: encrypts `data`, writes `tag`, returns true. Otherwise decrypts and returns
    /// whether `tag` matches (the caller wipes `data` when not). `chunk` is [`CHUNK`] outside the tests.
    #[inline]
    pub fn run(
        k: &Key,
        enc: bool,
        iv: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8; 16],
        chunk: usize,
    ) -> bool {
        let w = |i: usize| i32::from_be_bytes([iv[i], iv[i + 1], iv[i + 2], iv[i + 3]]);
        // Little-endian counter block; the text starts at block counter 2.
        // (One 16-byte store: the assembly loads it as one vector, which four 4-byte stores would stall.)
        // SAFETY: SSE2 is part of every x86_64 CPU (also for the addition below).
        #[allow(unused_unsafe)]
        let mut ctr = unsafe { _mm_set_epi32(w(0), w(4), w(8), 2) };
        let mut ghash = Accum([0; 2]);
        let (alen, dlen) = (aad.len() as u64, data.len() as u64);
        for a in aad.chunks(chunk) {
            // SAFETY: a is at most CHUNK readable bytes, a multiple of 16 except the last part; ghash is 16 bytes.
            unsafe { aad_update(k, ghash.ptr(), a.as_ptr(), a.len() as i32) };
        }
        let f: Update = if enc { enc_update } else { dec_update };
        for d in data.chunks_mut(chunk) {
            let (p, n) = (d.as_mut_ptr(), d.len());
            // SAFETY: p is n bytes (at most CHUNK, a multiple of 16 except the last part) read and written in
            // place, which the assembly allows; ctr is 16 bytes, ghash 16 bytes.
            unsafe {
                f(
                    k,
                    core::ptr::from_ref(&ctr).cast(),
                    ghash.ptr(),
                    p,
                    p,
                    n as i32,
                )
            };
            #[allow(unused_unsafe)]
            {
                // SAFETY: SSE2, see above. Adds to the low 32 bits only, as GCM's counter does.
                ctr = unsafe { _mm_add_epi32(ctr, _mm_set_epi32(0, 0, 0, (n / 16) as i32)) };
            }
        }
        if enc {
            // SAFETY: as above; the 16-byte tag is written over ghash.
            unsafe { enc_final(k, core::ptr::from_ref(&ctr).cast(), ghash.ptr(), alen, dlen) };
            tag[..8].copy_from_slice(&ghash.0[0].to_ne_bytes());
            tag[8..].copy_from_slice(&ghash.0[1].to_ne_bytes());
            return true;
        }
        // SAFETY: as above; tag is 16 readable bytes and taglen is 16.
        unsafe {
            dec_final(
                k,
                core::ptr::from_ref(&ctr).cast(),
                ghash.ptr(),
                alen,
                dlen,
                tag.as_ptr(),
                16,
            ) != 0
        }
    }

    /// The hash accumulator (secret until the tag is out), wiped on drop.
    #[repr(C, align(16))]
    struct Accum([u64; 2]);

    impl Accum {
        fn ptr(&mut self) -> *mut u8 {
            self.0.as_mut_ptr().cast()
        }
    }

    impl Drop for Accum {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
mod fast {
    use super::asm::{self, Key};
    use nextssl_core::{Error, Len, Result, SymmetricKey, Zeroizing};

    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;
    /// NIST SP 800-38D: at most 2^39 - 256 bits (2^36 - 32 bytes) of text.
    const MAX_TEXT: u64 = (1u64 << 36) - 32;

    #[inline]
    pub fn setkey(into: &mut Key, key: &SymmetricKey) -> Result<()> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        let k: &[u8; KEY_LEN] = key
            .as_bytes()
            .try_into()
            .map_err(|_| Error::Backend("aes-256-gcm key"))?;
        into.set(k);
        Ok(())
    }

    #[inline]
    fn check(nonce: &[u8], len: usize) -> Result<&[u8; NONCE_LEN]> {
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        if len as u64 > MAX_TEXT {
            return Err(Error::InvalidInput("aes-256-gcm: input too long"));
        }
        nonce
            .try_into()
            .map_err(|_| Error::Backend("aes-256-gcm nonce"))
    }

    /// Encrypts `buf` in place and appends the tag.
    #[inline]
    pub fn seal_vec(k: &Key, nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        let n = check(nonce, buf.len())?;
        buf.try_reserve_exact(TAG_LEN)
            .map_err(|_| Error::Backend("allocation failed"))?;
        let mut tag = [0u8; TAG_LEN];
        asm::run(k, true, n, aad, &mut buf[..], &mut tag, asm::CHUNK);
        buf.extend_from_slice(&tag);
        Ok(())
    }

    pub fn seal(k: &Key, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(pt.len().saturating_add(TAG_LEN))
            .map_err(|_| Error::Backend("allocation failed"))?;
        buf.extend_from_slice(pt);
        seal_vec(k, nonce, aad, &mut buf)?;
        Ok(buf)
    }

    pub fn open(k: &Key, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        Len::range(TAG_LEN, usize::MAX).check("ciphertext", ct.len())?;
        let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
        let n = check(nonce, body.len())?;
        let mut t = [0u8; TAG_LEN];
        t.copy_from_slice(tag);
        let mut buf = Zeroizing::new(Vec::new());
        buf.try_reserve_exact(body.len())
            .map_err(|_| Error::Backend("allocation failed"))?;
        buf.extend_from_slice(body);
        if !asm::run(k, false, n, aad, &mut buf[..], &mut t, asm::CHUNK) {
            // `buf` is wiped on drop: no unauthenticated plaintext is released.
            return Err(Error::AuthenticationFailed);
        }
        Ok(buf)
    }
}

struct Cipher {
    /// The aes-256-gcm-ring crate, for CPUs and targets without the assembly.
    other: Box<dyn Aead>,
}

impl Aead for Cipher {
    fn sizes(&self) -> Sizes {
        self.other.sizes()
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        #[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
        if asm::capable() {
            let mut k = asm::Key::EMPTY;
            fast::setkey(&mut k, key)?;
            return fast::seal(&k, nonce, aad, pt);
        }
        self.other.seal(key, nonce, aad, pt)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        #[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
        if asm::capable() {
            let mut k = asm::Key::EMPTY;
            fast::setkey(&mut k, key)?;
            return fast::open(&k, nonce, aad, ct);
        }
        self.other.open(key, nonce, aad, ct)
    }

    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn AeadKeyed + 'a>> {
        #[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
        if asm::capable() {
            let mut k = Box::new(Keyed(asm::Key::EMPTY));
            fast::setkey(&mut k.0, key)?;
            return Ok(k);
        }
        self.other.with_key(key)
    }
}

#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
struct Keyed(asm::Key);

#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
impl AeadKeyed for Keyed {
    fn seal(&self, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        fast::seal(&self.0, nonce, aad, pt)
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        fast::open(&self.0, nonce, aad, ct)
    }

    fn seal_in_place(&self, nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        fast::seal_vec(&self.0, nonce, aad, buf)
    }
}

/// Registry constructor. aes-256-gcm-linux takes no parameters.
pub fn new(params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(Cipher {
        other: nextssl_algo_aes_256_gcm_ring::new(params)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::{Error, Len};
    use serde_json::Value as J;
    use std::path::PathBuf;

    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;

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
            assert_eq!(doc["algorithm"], "aes-256-gcm-linux", "{file}");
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

    /// Short, block-sized and long texts, one-shot and keyed, give the aes-256-gcm crate's output; tampering is refused.
    #[test]
    fn split_paths_equal_reference() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_aes_256_gcm::new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[0x24u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        let kd = fast.with_key(&k).unwrap();
        for (len, alen) in [
            (0usize, 0usize),
            (1, 1),
            (16, 17),
            (8199, 300),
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

    /// Texts and associated data cut into several assembly calls (as beyond 1 GiB) give the bytes of one call.
    #[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
    #[test]
    fn chunked_calls_equal_one_call() {
        if !asm::capable() {
            eprintln!("CPU without AVX-512 VAES/VPCLMULQDQ: assembly not run here");
            return;
        }
        let mut k = asm::Key::EMPTY;
        k.set(&[0x51; 32]);
        for len in [0usize, 15, 16, 1000, 5000] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 3) as u8).collect();
            let (mut a, mut b) = (pt.clone(), pt.clone());
            let (mut ta, mut tb) = ([0u8; 16], [0u8; 16]);
            let iv = [0xfe; 12];
            assert!(asm::run(&k, true, &iv, &pt, &mut a, &mut ta, asm::CHUNK));
            assert!(asm::run(&k, true, &iv, &pt, &mut b, &mut tb, 48));
            assert_eq!((&a, ta), (&b, tb), "{len}");
            assert!(asm::run(&k, false, &iv, &pt, &mut b, &mut tb, 32));
            assert_eq!(b, pt);
        }
    }
}
