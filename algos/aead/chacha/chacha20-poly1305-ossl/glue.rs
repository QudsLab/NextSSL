//! Adapter: OpenSSL 3.5.6 ChaCha20-Poly1305 (the provider's cipher_chacha20_poly1305_hw.c over OpenSSL's x86_64
//! ChaCha20 and Poly1305 assembly; symbols renamed `nextssl__chacha20_poly1305_ossl__*`) -> nextssl `Aead`. Same
//! algorithm and encodings as `chacha20-poly1305` (RFC 8439): key 32 bytes, nonce 12 bytes, tag 16 bytes; `seal`
//! returns `ciphertext || tag`.
//!
//! Size split: OpenSSL's code pays a fixed cost per message (Poly1305 key block, context set-up) that ring's
//! stitched assembly does not, while OpenSSL's AVX-512 ChaCha20 and Poly1305 are faster on long texts. Texts
//! shorter than [`OSSL_MIN`] bytes therefore go to the chacha20-poly1305-ring crate (the same algorithm; a
//! differential test checks both against the chacha20-poly1305 crate), longer ones to OpenSSL's code. On targets
//! other than x86_64 the ring crate does all of it.

use nextssl_core::{Aead, AeadKeyed, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// RFC 8439 section 2.8: at most 2^38 - 64 bytes of text (block counter 1 ..= 2^32 - 1). OpenSSL's provider does
/// not check this, so the glue does.
#[cfg(target_arch = "x86_64")]
const MAX_TEXT: u64 = ((1u64 << 32) - 1) * 64;
/// Texts from this length on use OpenSSL's assembly; shorter ones the ring crate (measured crossover on Zen 4:
/// ring is ahead up to 1 KiB, OpenSSL from 16 KiB).
pub const OSSL_MIN: usize = 4096;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod asm {
    use core::ffi::c_int;

    extern "C" {
        #[link_name = "nextssl__chacha20_poly1305_ossl__nextssl_ossl_chacha20_poly1305"]
        fn ossl_chacha20_poly1305(
            enc: c_int,
            key: *const u8,
            nonce: *const u8,
            aad: *const u8,
            aadlen: usize,
            inp: *const u8,
            out: *mut u8,
            len: usize,
            tag: *mut u8,
        ) -> c_int;
    }

    extern "C" {
        #[link_name = "nextssl__chacha20_poly1305_ossl__nextssl_ossl_cp_new"]
        fn cp_new(
            enc: c_int,
            key: *const u8,
            nonce: *const u8,
            aad: *const u8,
            aadlen: usize,
        ) -> *mut core::ffi::c_void;
        #[link_name = "nextssl__chacha20_poly1305_ossl__nextssl_ossl_cp_update"]
        fn cp_update(
            ctx: *mut core::ffi::c_void,
            inp: *const u8,
            out: *mut u8,
            len: usize,
        ) -> c_int;
        #[link_name = "nextssl__chacha20_poly1305_ossl__nextssl_ossl_cp_final"]
        fn cp_final(ctx: *mut core::ffi::c_void, tag: *mut u8) -> c_int;
        #[link_name = "nextssl__chacha20_poly1305_ossl__nextssl_ossl_cp_free"]
        fn cp_free(ctx: *mut core::ffi::c_void);
    }

    /// One OpenSSL provider context for a streamed message; freed (and wiped by the shim) on drop.
    pub struct Ctx(core::ptr::NonNull<core::ffi::c_void>);

    // SAFETY: the context is plain memory owned by this value and only reached through `&mut self`.
    unsafe impl Send for Ctx {}

    impl Ctx {
        pub fn new(encrypt: bool, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8]) -> Option<Ctx> {
            // SAFETY: 32 key bytes, 12 nonce bytes and aad/len are readable for the call; the shim copies
            // what it keeps into the context it returns (or NULL).
            let p = unsafe {
                cp_new(
                    c_int::from(encrypt),
                    key.as_ptr(),
                    nonce.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                )
            };
            core::ptr::NonNull::new(p).map(Ctx)
        }

        pub fn update(&mut self, data: &mut [u8]) -> bool {
            let p = data.as_mut_ptr();
            // SAFETY: a live context from cp_new; p/len is the caller's buffer, processed in place (the
            // provider's aead_cipher allows in == out).
            unsafe { cp_update(self.0.as_ptr(), p, p, data.len()) == 1 }
        }

        /// Encrypt: writes the tag. Decrypt: true only when `tag` matches.
        pub fn finish(&mut self, tag: &mut [u8; 16]) -> bool {
            // SAFETY: a live context from cp_new; tag is 16 bytes, read (decrypt) or written (encrypt).
            unsafe { cp_final(self.0.as_ptr(), tag.as_mut_ptr()) == 1 }
        }
    }

    impl Drop for Ctx {
        fn drop(&mut self) {
            // SAFETY: the context came from cp_new and is freed exactly once, here.
            unsafe { cp_free(self.0.as_ptr()) }
        }
    }

    /// Encrypts `data` in place and returns the tag.
    pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
        let mut tag = [0u8; 16];
        let p = data.as_mut_ptr();
        // SAFETY: key 32, nonce 12 and tag 16 bytes; aad is aad.len() readable bytes; p is data.len() bytes read
        // and written in place (ChaCha20_ctr32 allows in == out; Poly1305 reads the ciphertext after it is
        // written). The function keeps no pointer after it returns.
        let rc = unsafe {
            ossl_chacha20_poly1305(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                p,
                p,
                data.len(),
                tag.as_mut_ptr(),
            )
        };
        // Encryption fails only for wrong key or nonce lengths, which the types rule out.
        assert_eq!(rc, 1);
        tag
    }

    /// Decrypts `data` in place; false when the tag does not match (the caller wipes `data`).
    pub fn open(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> bool {
        let mut t = *tag;
        let p = data.as_mut_ptr();
        // SAFETY: as in seal; Poly1305 reads each ciphertext byte before ChaCha20 overwrites it (the provider's
        // decrypt order). `t` is read only.
        unsafe {
            ossl_chacha20_poly1305(
                0,
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                p,
                p,
                data.len(),
                t.as_mut_ptr(),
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
        return Err(Error::InvalidInput("chacha20-poly1305: input too long"));
    }
    Ok(())
}

/// The chacha20-poly1305-ring crate, made once (short texts, and targets without OpenSSL's assembly).
fn ring() -> Result<&'static dyn Aead> {
    static P: std::sync::OnceLock<Box<dyn Aead>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_chacha20_poly1305_ring::new(&Params::new())?);
    }
    P.get()
        .map(|b| &**b)
        .ok_or(Error::Backend("chacha20-poly1305-ring"))
}

/// True when OpenSSL's assembly handles a text of `len` bytes.
fn use_ossl(len: usize) -> bool {
    cfg!(target_arch = "x86_64") && len >= OSSL_MIN
}

/// Appends the tag of `buf` (encrypted in place). Long texts only (see [`use_ossl`]).
#[cfg(target_arch = "x86_64")]
fn seal_vec(key: &[u8; KEY_LEN], nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
    let n = nonce_bytes(nonce)?;
    check_text(buf.len())?;
    buf.try_reserve_exact(TAG_LEN)
        .map_err(|_| Error::Backend("allocation failed"))?;
    let tag = asm::seal(key, &n, aad, &mut buf[..]);
    buf.extend_from_slice(&tag);
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn seal_with(key: &[u8; KEY_LEN], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(pt.len() + TAG_LEN)
        .map_err(|_| Error::Backend("allocation failed"))?;
    buf.extend_from_slice(pt);
    seal_vec(key, nonce, aad, &mut buf)?;
    Ok(buf)
}

/// Long texts only (see [`use_ossl`]).
#[cfg(target_arch = "x86_64")]
fn open_with(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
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
    if !asm::open(key, &n, aad, &mut buf[..], &t) {
        // `buf` is wiped on drop: no unauthenticated plaintext is released.
        return Err(Error::AuthenticationFailed);
    }
    Ok(buf)
}

#[cfg(not(target_arch = "x86_64"))]
fn seal_with(_: &[u8; KEY_LEN], _: &[u8], _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
    unreachable!("use_ossl is false off x86_64")
}

#[cfg(not(target_arch = "x86_64"))]
fn open_with(_: &[u8; KEY_LEN], _: &[u8], _: &[u8], _: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    unreachable!("use_ossl is false off x86_64")
}

#[cfg(not(target_arch = "x86_64"))]
fn seal_vec(_: &[u8; KEY_LEN], _: &[u8], _: &[u8], _: &mut Vec<u8>) -> Result<()> {
    unreachable!("use_ossl is false off x86_64")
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
        if use_ossl(pt.len()) {
            seal_with(&*key_bytes(key)?, nonce, aad, pt)
        } else {
            ring()?.seal(key, nonce, aad, pt)
        }
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if use_ossl(ct.len().saturating_sub(TAG_LEN)) {
            open_with(&*key_bytes(key)?, nonce, aad, ct)
        } else {
            ring()?.open(key, nonce, aad, ct)
        }
    }

    /// The key is checked and copied once, and ring's key object is built once.
    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn AeadKeyed + 'a>> {
        Ok(Box::new(Keyed {
            key: key_bytes(key)?,
            ring: ring()?.with_key(key)?,
        }))
    }
}

struct Keyed {
    key: Zeroizing<[u8; KEY_LEN]>,
    ring: Box<dyn AeadKeyed>,
}

impl AeadKeyed for Keyed {
    fn seal(&self, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        if use_ossl(pt.len()) {
            seal_with(&self.key, nonce, aad, pt)
        } else {
            self.ring.seal(nonce, aad, pt)
        }
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if use_ossl(ct.len().saturating_sub(TAG_LEN)) {
            open_with(&self.key, nonce, aad, ct)
        } else {
            self.ring.open(nonce, aad, ct)
        }
    }

    fn seal_in_place(&self, nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        if use_ossl(buf.len()) {
            seal_vec(&self.key, nonce, aad, buf)
        } else {
            self.ring.seal_in_place(nonce, aad, buf)
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn stream<'b>(
        &'b self,
        nonce: &[u8],
        aad: &[u8],
        encrypt: bool,
    ) -> Result<Box<dyn nextssl_core::AeadStream + 'b>> {
        let n = nonce_bytes(nonce)?;
        let ctx = asm::Ctx::new(encrypt, &self.key, &n, aad)
            .ok_or(Error::Backend("chacha20-poly1305: context"))?;
        Ok(Box::new(Stream {
            ctx,
            left: MAX_TEXT,
        }))
    }
}

/// One message in pieces through OpenSSL's provider context (cipher_chacha20_poly1305_hw.c).
#[cfg(target_arch = "x86_64")]
struct Stream {
    ctx: asm::Ctx,
    /// text bytes still allowed by RFC 8439's limit
    left: u64,
}

#[cfg(target_arch = "x86_64")]
impl nextssl_core::AeadStream for Stream {
    fn update(&mut self, buf: &mut [u8]) -> Result<()> {
        let len = buf.len() as u64;
        if len > self.left {
            return Err(Error::InvalidInput("chacha20-poly1305: input too long"));
        }
        if !self.ctx.update(buf) {
            return Err(Error::Backend("chacha20-poly1305: update"));
        }
        self.left -= len;
        Ok(())
    }

    fn finish(mut self: Box<Self>, tag: &mut [u8]) -> Result<()> {
        Len::fixed(TAG_LEN).check("tag", tag.len())?;
        let mut t = [0u8; TAG_LEN];
        t.copy_from_slice(tag);
        if !self.ctx.finish(&mut t) {
            return Err(Error::AuthenticationFailed);
        }
        tag.copy_from_slice(&t);
        Ok(())
    }
}

/// Registry constructor. chacha20-poly1305-ossl takes no parameters.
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

    /// Streaming in pieces gives `seal`'s ciphertext and tag; decryption in pieces checks the tag.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn stream_in_pieces_equals_seal() {
        let c = new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[0x42; 32], Len::range(0, 64)).unwrap();
        let kd = c.with_key(&k).unwrap();
        let (nonce, aad) = ([7u8; 12], b"header".as_slice());
        for len in [0usize, 1, 15, 16, 17, 63, 64, 65, 300, 5000] {
            let msg: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let sealed = c.seal(&k, &nonce, aad, &msg).unwrap();
            let (want_ct, want_tag) = sealed.split_at(len);
            for piece in [1usize, 16, 17, 64, 1000] {
                let mut st = kd.stream(&nonce, aad, true).unwrap();
                let mut buf = msg.clone();
                for chunk in buf.chunks_mut(piece) {
                    st.update(chunk).unwrap();
                }
                let mut tag = [0u8; 16];
                st.finish(&mut tag).unwrap();
                assert_eq!(
                    (&buf[..], &tag[..]),
                    (want_ct, want_tag),
                    "len {len} piece {piece}"
                );

                let mut st = kd.stream(&nonce, aad, false).unwrap();
                for chunk in buf.chunks_mut(piece) {
                    st.update(chunk).unwrap();
                }
                let mut tag = [0u8; 16];
                tag.copy_from_slice(want_tag);
                st.finish(&mut tag).unwrap();
                assert_eq!(buf, msg, "decrypt len {len} piece {piece}");
            }
            // a wrong tag is rejected
            let mut st = kd.stream(&nonce, aad, false).unwrap();
            let mut buf = want_ct.to_vec();
            st.update(&mut buf).unwrap();
            let mut bad = [0u8; 16];
            bad.copy_from_slice(want_tag);
            bad[0] ^= 1;
            assert!(matches!(
                st.finish(&mut bad),
                Err(Error::AuthenticationFailed)
            ));
        }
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
            assert_eq!(doc["algorithm"], "chacha20-poly1305-ossl");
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

    /// Both paths (ring below OSSL_MIN, OpenSSL from it) give the chacha20-poly1305 crate's output at the split.
    #[test]
    fn split_paths_equal_reference() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_chacha20_poly1305::new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[0x42u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        let kd = fast.with_key(&k).unwrap();
        for len in [
            OSSL_MIN - 1,
            OSSL_MIN,
            OSSL_MIN + 1,
            3 * OSSL_MIN + 7,
            1 << 20,
        ] {
            let pt: Vec<u8> = (0..len).map(|i| (i % 249) as u8).collect();
            let want = reference.seal(&k, &[5u8; NONCE_LEN], b"aad", &pt).unwrap();
            assert_eq!(
                fast.seal(&k, &[5u8; NONCE_LEN], b"aad", &pt).unwrap(),
                want,
                "{len}"
            );
            assert_eq!(
                kd.seal(&[5u8; NONCE_LEN], b"aad", &pt).unwrap(),
                want,
                "keyed {len}"
            );
            let mut b = pt.clone();
            kd.seal_in_place(&[5u8; NONCE_LEN], b"aad", &mut b).unwrap();
            assert_eq!(b, want, "in place {len}");
            assert_eq!(
                &kd.open(&[5u8; NONCE_LEN], b"aad", &want).unwrap()[..],
                &pt[..]
            );
            let mut t = want.clone();
            t[len / 2] ^= 1;
            assert_eq!(
                kd.open(&[5u8; NONCE_LEN], b"aad", &t).unwrap_err(),
                Error::AuthenticationFailed
            );
            assert_eq!(
                fast.open(&k, &[5u8; NONCE_LEN], b"aad", &t).unwrap_err(),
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
