//! Adapter: OpenSSL 3.5.6 x86_64 AES-XTS assembly (symbols renamed `nextssl__aes_256_xts_ossl__*`) -> nextssl
//! `BlockMode`. Same algorithm and encodings as `aes-256-xts`: key 64 bytes (two AES-256 keys, which must
//! differ), tweak 16 bytes, data at least one block (ciphertext stealing for the rest). OpenSSL's provider
//! logic is followed: AES-NI required, the VAES/AVX-512 routines when `aesni_xts_avx512_eligible()`.
//! Elsewhere (no AES-NI, or not x86_64) the aes-256-xts crate does the work.

use nextssl_core::{
    ct_eq, BlockMode, BlockModeKeyed, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing,
};

const KEY_LEN: usize = 64;
const KEY_MIN: usize = 64;
const KEY_MAX: usize = 64;
const NONCE_LEN: usize = 16;
const NONCE_MIN: usize = 16;
const NONCE_MAX: usize = 16;
const BLOCK_LEN: usize = 16;

fn key_ok(len: usize) -> bool {
    len == KEY_LEN
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod asm {
    use core::ffi::c_int;
    use zeroize::Zeroize;

    /// OpenSSL's `AES_KEY` (include/openssl/aes.h): 4 * (AES_MAXNR + 1) round-key words and the round count.
    #[repr(C, align(16))]
    pub struct AesKey {
        rd_key: [u32; 60],
        rounds: c_int,
    }

    impl AesKey {
        fn zero() -> Self {
            AesKey {
                rd_key: [0; 60],
                rounds: 0,
            }
        }
    }

    impl Drop for AesKey {
        fn drop(&mut self) {
            self.rd_key.zeroize();
            self.rounds = 0;
        }
    }

    type XtsFn =
        unsafe extern "C" fn(*const u8, *mut u8, usize, *const AesKey, *const AesKey, *const u8);

    extern "C" {
        #[link_name = "nextssl__aes_256_xts_ossl__nextssl_ossl_aesni_capable"]
        fn aesni_capable() -> c_int;
        #[link_name = "nextssl__aes_256_xts_ossl__aesni_xts_avx512_eligible"]
        fn aesni_xts_avx512_eligible() -> c_int;
        #[link_name = "nextssl__aes_256_xts_ossl__aesni_set_encrypt_key"]
        fn aesni_set_encrypt_key(user_key: *const u8, bits: c_int, key: *mut AesKey) -> c_int;
        #[link_name = "nextssl__aes_256_xts_ossl__aesni_set_decrypt_key"]
        fn aesni_set_decrypt_key(user_key: *const u8, bits: c_int, key: *mut AesKey) -> c_int;
        #[link_name = "nextssl__aes_256_xts_ossl__aesni_xts_encrypt"]
        fn aesni_xts_encrypt(
            i: *const u8,
            o: *mut u8,
            len: usize,
            k1: *const AesKey,
            k2: *const AesKey,
            iv: *const u8,
        );
        #[link_name = "nextssl__aes_256_xts_ossl__aesni_xts_decrypt"]
        fn aesni_xts_decrypt(
            i: *const u8,
            o: *mut u8,
            len: usize,
            k1: *const AesKey,
            k2: *const AesKey,
            iv: *const u8,
        );
        #[link_name = "nextssl__aes_256_xts_ossl__aesni_xts_256_encrypt_avx512"]
        fn aesni_xts_256_encrypt_avx512(
            i: *const u8,
            o: *mut u8,
            len: usize,
            k1: *const AesKey,
            k2: *const AesKey,
            iv: *const u8,
        );
        #[link_name = "nextssl__aes_256_xts_ossl__aesni_xts_256_decrypt_avx512"]
        fn aesni_xts_256_decrypt_avx512(
            i: *const u8,
            o: *mut u8,
            len: usize,
            k1: *const AesKey,
            k2: *const AesKey,
            iv: *const u8,
        );
    }

    /// The routines OpenSSL's provider would pick on this CPU (cipher_aes_xts_hw.c), or `None` without AES-NI.
    #[derive(Clone, Copy)]
    pub struct Impl {
        enc: XtsFn,
        dec: XtsFn,
    }

    pub fn detect() -> Option<Impl> {
        static IMPL: std::sync::OnceLock<Option<Impl>> = std::sync::OnceLock::new();
        *IMPL.get_or_init(|| {
            // SAFETY: both take no arguments; they run OpenSSL's CPUID probe once (OnceLock) and read its result.
            unsafe {
                if aesni_capable() == 0 {
                    return None;
                }
                Some(if aesni_xts_avx512_eligible() != 0 {
                    Impl {
                        enc: aesni_xts_256_encrypt_avx512,
                        dec: aesni_xts_256_decrypt_avx512,
                    }
                } else {
                    Impl {
                        enc: aesni_xts_encrypt,
                        dec: aesni_xts_decrypt,
                    }
                })
            }
        })
    }

    /// The three key schedules of one XTS key: data key for encryption and for decryption, tweak key.
    pub struct Keys {
        k1_enc: Box<AesKey>,
        k1_dec: Box<AesKey>,
        k2_enc: Box<AesKey>,
    }

    pub fn keys(key: &[u8]) -> Keys {
        assert_eq!(key.len(), 64);
        let (k1, k2) = key.split_at(32);
        let mut k = Keys {
            k1_enc: Box::new(AesKey::zero()),
            k1_dec: Box::new(AesKey::zero()),
            k2_enc: Box::new(AesKey::zero()),
        };
        // SAFETY: each user key is 32 bytes (bits = 256) and each AesKey is a valid, writable AES_KEY.
        // aesni_set_*_key returns non-zero only for a null pointer or a bit count other than 128/192/256.
        unsafe {
            assert_eq!(aesni_set_encrypt_key(k1.as_ptr(), 256, &mut *k.k1_enc), 0);
            assert_eq!(aesni_set_decrypt_key(k1.as_ptr(), 256, &mut *k.k1_dec), 0);
            assert_eq!(aesni_set_encrypt_key(k2.as_ptr(), 256, &mut *k.k2_enc), 0);
        }
        k
    }

    /// XTS over `buf` (at least 16 bytes) in place; OpenSSL's own `speed` calls these routines with
    /// input == output, and the differential test checks that in place equals a separate output.
    pub fn run_in_place(imp: Impl, k: &Keys, encrypt: bool, tweak: &[u8; 16], buf: &mut [u8]) {
        assert!(buf.len() >= 16);
        let (f, k1) = if encrypt {
            (imp.enc, &*k.k1_enc)
        } else {
            (imp.dec, &*k.k1_dec)
        };
        let p = buf.as_mut_ptr();
        // SAFETY: buf has buf.len() bytes (>= 16, as OpenSSL's provider requires) and is both input and
        // output, which OpenSSL's XTS routines allow; k1/k2 are schedules made by aesni_set_*_key for the
        // direction OpenSSL's provider uses; tweak is 16 bytes.
        unsafe { f(p, p, buf.len(), k1, &*k.k2_enc, tweak.as_ptr()) };
    }
}

struct Mode {}

fn check(key: &SymmetricKey) -> Result<()> {
    if !key_ok(key.len()) {
        return Err(Error::InvalidLength {
            what: "key",
            got: key.len(),
            min: KEY_MIN,
            max: KEY_MAX,
        });
    }
    let (k1, k2) = key.as_bytes().split_at(KEY_LEN / 2);
    if ct_eq(k1, k2) {
        return Err(Error::InvalidInput(
            "xts: the two key halves must differ (FIPS 140-3 IG C.I)",
        ));
    }
    Ok(())
}

fn check_lengths(key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
    if !key_ok(key.len()) {
        return Err(Error::InvalidLength {
            what: "key",
            got: key.len(),
            min: KEY_MIN,
            max: KEY_MAX,
        });
    }
    Len::range(NONCE_MIN, NONCE_MAX).check("nonce", nonce.len())
}

#[cfg(target_arch = "x86_64")]
fn tweak_and_len<'n>(nonce: &'n [u8], data: &[u8]) -> Result<&'n [u8; 16]> {
    Len::range(NONCE_MIN, NONCE_MAX).check("nonce", nonce.len())?;
    if data.len() < BLOCK_LEN {
        return Err(Error::InvalidLength {
            what: "data",
            got: data.len(),
            min: BLOCK_LEN,
            max: usize::MAX,
        });
    }
    // A reference to the caller's 16 bytes, not a copy: a fresh 16-byte copy read back at once by the assembly
    // cost about 20 ns per call (a store-forwarding stall), more than the whole 16-byte XTS operation.
    <&[u8; 16]>::try_from(nonce).map_err(|_| Error::Backend("xts tweak"))
}

/// A key bound for `with_key`: OpenSSL key schedules, or the portable crate where there is no assembly.
enum Bound<'a> {
    #[cfg(target_arch = "x86_64")]
    Asm(asm::Impl, asm::Keys),
    Portable(Box<dyn BlockModeKeyed + 'a>),
}

/// The aes-256-xts crate, made once.
fn portable() -> Result<&'static dyn BlockMode> {
    static P: std::sync::OnceLock<Box<dyn BlockMode>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_aes_256_xts::new(&Params::new())?);
    }
    P.get().map(|b| &**b).ok_or(Error::Backend("aes-256-xts"))
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        // Same order of checks as aes-256-xts: key length, tweak length, then the key halves.
        check_lengths(key, nonce)?;
        self.with_key(key)?.encrypt(nonce, pt)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check_lengths(key, nonce)?;
        self.with_key(key)?.decrypt(nonce, ct)
    }

    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn BlockModeKeyed + 'a>> {
        check(key)?;
        #[cfg(target_arch = "x86_64")]
        if let Some(imp) = asm::detect() {
            return Ok(Box::new(Bound::Asm(imp, asm::keys(key.as_bytes()))));
        }
        Ok(Box::new(Bound::Portable(portable()?.with_key(key)?)))
    }
}

impl BlockModeKeyed for Bound<'_> {
    fn encrypt(&self, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let mut buf = pt.to_vec();
        self.encrypt_in_place(nonce, &mut buf)?;
        Ok(buf)
    }

    fn decrypt(&self, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut buf = Zeroizing::new(ct.to_vec());
        self.decrypt_in_place(nonce, &mut buf)?;
        Ok(buf)
    }

    fn encrypt_in_place(&self, nonce: &[u8], buf: &mut [u8]) -> Result<()> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(imp, k) => {
                asm::run_in_place(*imp, k, true, tweak_and_len(nonce, buf)?, buf);
                Ok(())
            }
            Bound::Portable(p) => p.encrypt_in_place(nonce, buf),
        }
    }

    fn decrypt_in_place(&self, nonce: &[u8], buf: &mut [u8]) -> Result<()> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(imp, k) => {
                asm::run_in_place(*imp, k, false, tweak_and_len(nonce, buf)?, buf);
                Ok(())
            }
            Bound::Portable(p) => p.decrypt_in_place(nonce, buf),
        }
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode {}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Value;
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

    fn params_of(v: &J) -> Params {
        let mut p = Params::new();
        if let Some(o) = v.get("params").and_then(J::as_object) {
            for (k, val) in o {
                if let Some(n) = val.as_u64() {
                    p.set(k, Value::U64(n));
                } else {
                    p.set(k, Value::Str(val.as_str().unwrap().to_string()));
                }
            }
        }
        p
    }

    #[test]
    fn sizes_match_metadata() {
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.key, Some(Len::fixed(64)));
        assert_eq!(s.nonce, Some(Len::fixed(16)));
        assert_eq!(s.block, Some(Len::fixed(BLOCK_LEN)));
    }

    #[test]
    fn all_kat_files() {
        let (mut n, mut bad) = (0, 0);
        for file in ["acvp-xts.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "aes-256-xts-ossl");
            for v in doc["vectors"].as_array().unwrap() {
                let id = v["id"].as_str().unwrap();
                let m = new(&params_of(v)).unwrap();
                let k = key(&unhex(v["key_hex"].as_str().unwrap()));
                let nonce = unhex(v["nonce_hex"].as_str().unwrap());
                let pt = unhex(v["pt_hex"].as_str().unwrap());
                let ct = unhex(v["ct_hex"].as_str().unwrap());
                assert_eq!(
                    m.encrypt(&k, &nonce, &pt).unwrap(),
                    ct,
                    "encrypt {file}/{id}"
                );
                assert_eq!(
                    &m.decrypt(&k, &nonce, &ct).unwrap()[..],
                    &pt[..],
                    "decrypt {file}/{id}"
                );
                n += 1;
            }
            for v in doc["invalid"].as_array().into_iter().flatten() {
                let id = v["id"].as_str().unwrap();
                let m = new(&params_of(v)).unwrap();
                let k = key(&unhex(v["key_hex"].as_str().unwrap()));
                let nonce = unhex(v["nonce_hex"].as_str().unwrap());
                let ct = unhex(v["ct_hex"].as_str().unwrap());
                assert!(
                    m.decrypt(&k, &nonce, &ct).is_err(),
                    "invalid accepted {file}/{id}"
                );
                bad += 1;
            }
        }
        assert!(n >= 4, "too few KATs ran: {n}");
        eprintln!("KAT vectors: {n} valid, {bad} invalid");
    }

    #[test]
    fn rejects_bad_lengths() {
        let m = new(&Params::new()).unwrap();
        let data = [1u8; 32];
        for bad in 0..=KEY_MAX + 1 {
            if key_ok(bad) {
                continue;
            }
            let r = m.encrypt(&key(&vec![1u8; bad]), &[0u8; NONCE_MIN], &data);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "key {bad}");
        }
        let k = key(&[9u8; KEY_MIN]);
        let r = m.encrypt(&k, &[0u8; NONCE_MAX + 1], &data);
        assert!(matches!(r, Err(Error::InvalidLength { .. })), "long nonce");
        if NONCE_MIN > 0 {
            let mut short = vec![0u8; NONCE_MIN];
            short.pop();
            let r = m.encrypt(&k, &short, &data);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "short nonce");
        }
    }

    /// Same output as the aes-256-xts crate for whole blocks and for ciphertext stealing (lengths that are
    /// not a multiple of 16), and `with_key` equals the one-shot calls.
    #[test]
    fn equals_aes_256_xts_crate() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_aes_256_xts::new(&Params::new()).unwrap();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let lens = [
            16usize, 17, 31, 32, 33, 47, 48, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512,
            4096, 4111, 65_536,
        ];
        for (i, &len) in lens.iter().chain([0usize; 60].iter()).enumerate() {
            let len = if i < lens.len() {
                len
            } else {
                16 + (next() % 5000) as usize
            };
            let mut buf = |n: usize| (0..n).map(|_| next() as u8).collect::<Vec<u8>>();
            let k = key(&buf(KEY_LEN));
            let tweak = buf(NONCE_LEN);
            let pt = buf(len);
            let c1 = fast.encrypt(&k, &tweak, &pt).unwrap();
            let c2 = reference.encrypt(&k, &tweak, &pt).unwrap();
            assert_eq!(c1, c2, "encrypt differs at {len} bytes");
            assert_eq!(
                &fast.decrypt(&k, &tweak, &c2).unwrap()[..],
                &pt[..],
                "decrypt {len}"
            );
            let kd = fast.with_key(&k).unwrap();
            assert_eq!(
                kd.encrypt(&tweak, &pt).unwrap(),
                c1,
                "with_key encrypt {len}"
            );
            assert_eq!(
                &kd.decrypt(&tweak, &c1).unwrap()[..],
                &pt[..],
                "with_key decrypt {len}"
            );
            let mut b = pt.clone();
            kd.encrypt_in_place(&tweak, &mut b).unwrap();
            assert_eq!(b, c1, "encrypt_in_place {len}");
            kd.decrypt_in_place(&tweak, &mut b).unwrap();
            assert_eq!(b, pt, "decrypt_in_place {len}");
        }
        let same = key(&[5u8; KEY_LEN]);
        assert!(matches!(fast.with_key(&same), Err(Error::InvalidInput(_))));
        assert!(matches!(
            fast.with_key(&key(&[1u8; 32])),
            Err(Error::InvalidLength { .. })
        ));
    }
}
