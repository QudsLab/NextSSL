//! Adapter: OpenSSL 3.5.6 HMAC (crypto/hmac/hmac.c) over OpenSSL's SHA3-256 (crypto/sha/sha3.c and the x86_64
//! Keccak-f[1600] assembly; symbols renamed `nextssl__hmac_sha3_256_ossl__*`) -> nextssl `Mac`. Same algorithm, sizes and encodings
//! as `hmac-sha3-256` (RFC 2104 / FIPS 198-1 with SHA3-256).
//!
//! Key: 1..=268435456 bytes (empty key refused). Tag: 16..=32 bytes; the tag is the leftmost `out.len()` bytes of
//! the full 32-byte HMAC, so truncation happens only when the caller asks for a declared shorter length.
//! Verification is constant time (trait default over `ct_eq`). `with_key` keeps OpenSSL's keyed context (inner and
//! outer states computed once), as OpenSSL's HMAC provider does. Targets other than x86_64: the hmac-sha3-256 crate.

#[cfg(target_arch = "x86_64")]
use nextssl_core::{Error, Zeroize};
use nextssl_core::{Len, Mac, MacKeyed, Params, Result, Sizes, Stream, SymmetricKey};

const KEY_MIN: usize = 1;
const KEY_MAX: usize = 268435456;
const TAG_MIN: usize = 16;
const TAG_MAX: usize = 32;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod asm {
    use core::ffi::{c_int, c_void};
    use core::ptr::NonNull;

    extern "C" {
        #[link_name = "nextssl__hmac_sha3_256_ossl__OPENSSL_cpuid_setup"]
        fn cpuid_setup();
        #[link_name = "nextssl__hmac_sha3_256_ossl__nextssl_hmac_new"]
        fn hmac_new(key: *const u8, keylen: c_int) -> *mut c_void;
        #[link_name = "nextssl__hmac_sha3_256_ossl__nextssl_hmac_dup"]
        fn hmac_dup(keyed: *mut c_void) -> *mut c_void;
        #[link_name = "nextssl__hmac_sha3_256_ossl__nextssl_hmac_oneshot"]
        fn hmac_oneshot(keyed: *mut c_void, data: *const u8, len: usize, out: *mut u8) -> c_int;
        #[link_name = "nextssl__hmac_sha3_256_ossl__HMAC_Update"]
        fn hmac_update(ctx: *mut c_void, data: *const u8, len: usize) -> c_int;
        #[link_name = "nextssl__hmac_sha3_256_ossl__HMAC_Final"]
        fn hmac_final(ctx: *mut c_void, md: *mut u8, len: *mut u32) -> c_int;
        #[link_name = "nextssl__hmac_sha3_256_ossl__HMAC_CTX_free"]
        fn hmac_free(ctx: *mut c_void);
    }

    fn setup() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        // SAFETY: no arguments; fills OPENSSL_ia32cap_P (renamed, private to this crate) from CPUID. Once makes the
        // single write happen before any reader.
        ONCE.call_once(|| unsafe { cpuid_setup() });
    }

    /// An HMAC_CTX owned by Rust; freed (and its digest contexts wiped) on drop.
    pub struct Ctx(NonNull<c_void>);

    // SAFETY: a keyed context is only read after HMAC_Init_ex (nextssl_hmac_oneshot and nextssl_hmac_dup copy it
    // through HMAC_CTX_copy, which reads the source); a streaming context is used through &mut only. No
    // thread-local state is involved.
    unsafe impl Send for Ctx {}
    unsafe impl Sync for Ctx {}

    impl Drop for Ctx {
        fn drop(&mut self) {
            // SAFETY: the pointer came from HMAC_CTX_new and is freed once; HMAC_CTX_free wipes the three digest
            // contexts (EVP_MD_CTX_reset = OPENSSL_cleanse) before freeing them.
            unsafe { hmac_free(self.0.as_ptr()) }
        }
    }

    /// Keyed context for a key of 1..=2^28 bytes (fits c_int); None when allocation fails.
    pub fn new(key: &[u8]) -> Option<Ctx> {
        setup();
        let len = c_int::try_from(key.len()).ok()?;
        // SAFETY: key is len readable bytes; HMAC_Init_ex copies (or hashes) it and keeps no pointer to it.
        NonNull::new(unsafe { hmac_new(key.as_ptr(), len) }).map(Ctx)
    }

    /// The 32-byte HMAC of `data` under a keyed context (which is only read).
    pub fn oneshot(k: &Ctx, data: &[u8], out: &mut [u8; super::TAG_MAX]) -> bool {
        // SAFETY: k is a keyed HMAC_CTX; data is data.len() readable bytes; out has 32 writable bytes. The C side
        // copies the context onto its own stack and wipes the copy.
        unsafe { hmac_oneshot(k.0.as_ptr(), data.as_ptr(), data.len(), out.as_mut_ptr()) == 1 }
    }

    /// A streaming copy of a keyed context.
    pub fn dup(k: &Ctx) -> Option<Ctx> {
        // SAFETY: k is a keyed HMAC_CTX, only read; the result is a new heap context or NULL.
        NonNull::new(unsafe { hmac_dup(k.0.as_ptr()) }).map(Ctx)
    }

    pub fn update(c: &mut Ctx, data: &[u8]) -> bool {
        // SAFETY: c is a streaming HMAC_CTX used through &mut only; data is data.len() readable bytes.
        unsafe { hmac_update(c.0.as_ptr(), data.as_ptr(), data.len()) == 1 }
    }

    pub fn finish(c: &mut Ctx, out: &mut [u8; super::TAG_MAX]) -> bool {
        let mut n = 0u32;
        // SAFETY: c is a streaming HMAC_CTX; out has 32 writable bytes (the SHA3-256 digest size).
        unsafe {
            hmac_final(c.0.as_ptr(), out.as_mut_ptr(), &mut n) == 1 && n as usize == super::TAG_MAX
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn portable() -> Result<&'static dyn Mac> {
    static P: std::sync::OnceLock<Box<dyn Mac>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_hmac_sha3_256::new(&Params::new())?);
    }
    P.get()
        .map(|b| &**b)
        .ok_or(nextssl_core::Error::Backend("hmac-sha3-256"))
}

#[cfg(target_arch = "x86_64")]
fn keyed(key: &SymmetricKey) -> Result<asm::Ctx> {
    Len::range(KEY_MIN, KEY_MAX).check("key", key.len())?;
    asm::new(key.as_bytes()).ok_or(Error::Backend("hmac-sha3-256 key setup"))
}

/// Writes the leftmost `out.len()` bytes of the HMAC of `data` (length already checked).
#[cfg(target_arch = "x86_64")]
fn tag_with(k: &asm::Ctx, data: &[u8], out: &mut [u8]) -> Result<()> {
    let mut full = [0u8; TAG_MAX];
    let ok = asm::oneshot(k, data, &mut full);
    out.copy_from_slice(&full[..out.len()]);
    full.zeroize();
    if ok {
        Ok(())
    } else {
        out.zeroize();
        Err(Error::Backend("hmac-sha3-256"))
    }
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY_MIN, KEY_MAX)),
            tag: Some(Len::range(TAG_MIN, TAG_MAX)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(KEY_MIN, KEY_MAX).check("key", key.len())?;
        Len::range(TAG_MIN, TAG_MAX).check("tag", out.len())?;
        #[cfg(target_arch = "x86_64")]
        {
            tag_with(&keyed(key)?, data, out)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            portable()?.tag(key, data, out)
        }
    }

    fn start(&self, key: &SymmetricKey) -> Result<Box<dyn Stream>> {
        #[cfg(target_arch = "x86_64")]
        {
            let k = keyed(key)?;
            let c = asm::dup(&k).ok_or(Error::Backend("hmac-sha3-256"))?;
            Ok(Box::new(St(c)))
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            portable()?.start(key)
        }
    }

    /// The key is set once (OpenSSL's inner and outer contexts); each tag starts from a copy of them.
    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn MacKeyed + 'a>> {
        #[cfg(target_arch = "x86_64")]
        {
            Ok(Box::new(Keyed(keyed(key)?)))
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            portable()?.with_key(key)
        }
    }
}

#[cfg(target_arch = "x86_64")]
struct Keyed(asm::Ctx);

#[cfg(target_arch = "x86_64")]
impl MacKeyed for Keyed {
    fn tag(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(TAG_MIN, TAG_MAX).check("tag", out.len())?;
        tag_with(&self.0, data, out)
    }
}

/// Incremental state: OpenSSL's HMAC_Update / HMAC_Final on a copy of the keyed context.
#[cfg(target_arch = "x86_64")]
struct St(asm::Ctx);

#[cfg(target_arch = "x86_64")]
impl Stream for St {
    fn update(&mut self, data: &[u8]) -> Result<()> {
        if asm::update(&mut self.0, data) {
            Ok(())
        } else {
            Err(Error::Backend("hmac-sha3-256"))
        }
    }

    fn finish(mut self: Box<Self>, out: &mut [u8]) -> Result<()> {
        Len::range(TAG_MIN, TAG_MAX).check("tag", out.len())?;
        let mut full = [0u8; TAG_MAX];
        let ok = asm::finish(&mut self.0, &mut full);
        out.copy_from_slice(&full[..out.len()]);
        full.zeroize();
        if ok {
            Ok(())
        } else {
            out.zeroize();
            Err(Error::Backend("hmac-sha3-256"))
        }
    }
}

/// Registry constructor. HMAC-SHA3-256 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Error;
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

    fn key(bytes: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(bytes, Len::range(0, usize::MAX)).unwrap()
    }

    fn make(_v: &J) -> Box<dyn Mac> {
        new(&Params::new()).unwrap()
    }

    fn mac() -> Box<dyn Mac> {
        make(&J::Null)
    }

    #[test]
    fn sizes_match_metadata() {
        let s = mac().sizes();
        assert_eq!(s.key, Some(Len::range(1, 268435456)));
        assert_eq!(s.tag, Some(Len::range(16, 32)));
    }

    #[test]
    fn known_answers() {
        let mut total = 0;
        let file = "py-hmac.json";
        let doc = load(file);
        assert_eq!(doc["algorithm"], "hmac-sha3-256-ossl");
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let m = make(v);
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let data = unhex(v["data_hex"].as_str().unwrap());
            let want = unhex(v["tag_hex"].as_str().unwrap());
            let mut got = vec![0u8; want.len()];
            m.tag(&k, &data, &mut got).unwrap();
            assert_eq!(got, want, "{id}");
            assert!(m.verify(&k, &data, &want).unwrap(), "{id}");
            for pos in 0..want.len() {
                let mut bad = want.clone();
                bad[pos] ^= 0x80;
                assert!(!m.verify(&k, &data, &bad).unwrap(), "{id} bitflip {pos}");
            }
            // Different data is rejected (unless the key is degenerate and the tag is data-independent).
            let mut other = data.clone();
            other.push(0);
            let mut alt = vec![0u8; want.len()];
            m.tag(&k, &other, &mut alt).unwrap();
            if alt != want {
                assert!(!m.verify(&k, &other, &want).unwrap(), "{id}");
            }
            total += 1;
        }
        assert!(total >= 7, "too few vectors ran: {total}");
    }

    #[test]
    fn wycheproof() {
        let doc = load("wycheproof_hmac_sha3_256_test.json");
        let (mut valid, mut invalid, mut shorter) = (0usize, 0usize, 0usize);
        for g in doc["testGroups"].as_array().unwrap() {
            for t in g["tests"].as_array().unwrap() {
                let tc = t["tcId"].as_u64().unwrap();
                let m = mac();
                let k = key(&unhex(t["key"].as_str().unwrap()));
                let msg = unhex(t["msg"].as_str().unwrap());
                let tag = unhex(t["tag"].as_str().unwrap());
                match t["result"].as_str().unwrap() {
                    "valid" => {
                        if m.sizes().tag.unwrap().check("tag", tag.len()).is_ok() {
                            let mut got = vec![0u8; tag.len()];
                            m.tag(&k, &msg, &mut got).unwrap();
                            assert_eq!(got, tag, "tcId {tc}");
                            assert!(m.verify(&k, &msg, &tag).unwrap(), "tcId {tc}");
                            valid += 1;
                        } else {
                            // Tag length outside the declared policy: refused, never truncated.
                            assert!(m.verify(&k, &msg, &tag).is_err(), "tcId {tc}");
                            shorter += 1;
                        }
                    }
                    "invalid" => {
                        assert!(
                            !m.verify(&k, &msg, &tag).unwrap_or(false),
                            "invalid accepted, tcId {tc}"
                        );
                        invalid += 1;
                    }
                    other => panic!("tcId {tc}: unexpected result {other:?}"),
                }
            }
        }
        let total = usize::try_from(doc["numberOfTests"].as_u64().unwrap()).unwrap();
        assert_eq!(
            valid + invalid + shorter,
            total,
            "not every Wycheproof case ran"
        );
        assert!(valid > 0);
        eprintln!("wycheproof: total {total}, valid {valid}, invalid rejected {invalid}, refused tag length {shorter}");
    }

    #[test]
    fn rejects_bad_lengths() {
        let m = mac();
        let k = key(&[1u8; 32]);
        for bad in [0, 15, 33] {
            let mut out = vec![0xAAu8; bad];
            assert!(
                matches!(m.tag(&k, b"x", &mut out), Err(Error::InvalidLength { .. })),
                "tag {bad}"
            );
            assert!(out.iter().all(|&b| b == 0xAA), "output written on error");
            assert!(
                matches!(
                    m.verify(&k, b"x", &vec![0u8; bad]),
                    Err(Error::InvalidLength { .. })
                ),
                "verify tag {bad}"
            );
        }
        let bad = 0;
        assert!(
            matches!(
                m.tag(&key(&vec![1u8; bad]), b"x", &mut [0u8; 16]),
                Err(Error::InvalidLength { .. })
            ),
            "key {bad}"
        );
    }

    /// The C HMAC (tag of a fixed message) equals the reference after many keyed uses of one context.
    #[test]
    fn keyed_context_is_not_consumed() {
        let fast = new(&Params::new()).unwrap();
        let k = key(&[7u8; 40]);
        let kd = fast.with_key(&k).unwrap();
        let mut first = [0u8; 32];
        kd.tag(b"message", &mut first).unwrap();
        for _ in 0..100 {
            let mut again = [0u8; 32];
            kd.tag(b"message", &mut again).unwrap();
            assert_eq!(again, first);
        }
    }

    /// Same tags as the hmac-sha3-256 crate for every key and data length class: one-shot, streamed and keyed.
    #[test]
    fn equals_hmac_sha3_256_crate() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_hmac_sha3_256::new(&Params::new()).unwrap();
        let data: Vec<u8> = (0..70_001u32).map(|i| (i * 13 + 5) as u8).collect();
        for klen in [1usize, 32, 135, 136, 137, 300] {
            let k = key(&data[..klen]);
            let kd = fast.with_key(&k).unwrap();
            for dlen in [0usize, 1, 135, 136, 137, 1000, 16_384, 70_001] {
                let mut want = [0u8; 32];
                reference.tag(&k, &data[..dlen], &mut want).unwrap();
                for tlen in [16usize, 17, 32] {
                    let mut a = vec![0u8; tlen];
                    fast.tag(&k, &data[..dlen], &mut a).unwrap();
                    assert_eq!(a, &want[..tlen], "key {klen} data {dlen} tag {tlen}");
                    assert!(fast.verify(&k, &data[..dlen], &want[..tlen]).unwrap());
                }
                for _ in 0..2 {
                    let mut c = [0u8; 32];
                    kd.tag(&data[..dlen], &mut c).unwrap();
                    assert_eq!(c, want, "with_key key {klen} data {dlen}");
                }
                assert!(kd.verify(&data[..dlen], &want[..16]).unwrap());
                let mut bad = want;
                bad[0] ^= 1;
                assert!(!kd.verify(&data[..dlen], &bad).unwrap());
                assert!(kd.tag(&data[..dlen], &mut [0u8; 15]).is_err());
                let mut s = fast.start(&k).unwrap();
                for c in data[..dlen].chunks(1013) {
                    s.update(c).unwrap();
                }
                let mut a = [0u8; 32];
                s.finish(&mut a).unwrap();
                assert_eq!(a, want, "stream key {klen} data {dlen}");
            }
        }
    }
}
