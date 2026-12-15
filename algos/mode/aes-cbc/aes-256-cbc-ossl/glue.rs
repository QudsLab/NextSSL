//! Adapter: OpenSSL 3.5.6 AES-256-CBC (aesni_cbc_encrypt and the AES-NI key schedules of aesni-x86_64.pl; symbols
//! renamed `nextssl__aes_256_cbc_ossl__*`) -> nextssl `BlockMode`. Same algorithm, parameters and encodings as
//! `aes-256-cbc` (NIST SP 800-38A): key 32 bytes, IV 16 bytes, `padding` = `none` (data must be whole blocks) or
//! `pkcs7` (RustCrypto `block-padding`, the padding code the aes-256-cbc crate uses). Targets other than x86_64,
//! and CPUs without AES-NI, use the aes-256-cbc crate.

#[cfg(target_arch = "x86_64")]
use block_padding::{Padding as _, Pkcs7};
use nextssl_core::{
    BlockMode, BlockModeKeyed, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing,
};

const KEY_MIN: usize = 32;
const KEY_MAX: usize = 32;
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const NONCE_MIN: usize = 16;
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const NONCE_MAX: usize = 16;
const BLOCK_LEN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Padding {
    None,
    Pkcs7,
}

/// Key lengths accepted (anything else is `InvalidLength`).
fn key_ok(len: usize) -> bool {
    len == 32
}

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
        #[link_name = "nextssl__aes_256_cbc_ossl__nextssl_ossl_aesni_capable"]
        fn aesni_capable() -> c_int;
        #[link_name = "nextssl__aes_256_cbc_ossl__aesni_set_encrypt_key"]
        fn aesni_set_encrypt_key(user_key: *const u8, bits: c_int, key: *mut AesKey) -> c_int;
        #[link_name = "nextssl__aes_256_cbc_ossl__aesni_set_decrypt_key"]
        fn aesni_set_decrypt_key(user_key: *const u8, bits: c_int, key: *mut AesKey) -> c_int;
        #[link_name = "nextssl__aes_256_cbc_ossl__aesni_cbc_encrypt"]
        fn aesni_cbc_encrypt(
            inp: *const u8,
            out: *mut u8,
            length: usize,
            key: *const AesKey,
            ivec: *mut u8,
            enc: c_int,
        );
    }

    /// OpenSSL's AESNI_CAPABLE, probed once.
    pub fn capable() -> bool {
        static C: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        // SAFETY: no arguments; runs OpenSSL's CPUID probe and reads its result.
        *C.get_or_init(|| unsafe { aesni_capable() != 0 })
    }

    /// Encryption and decryption key schedules of one 32-byte key.
    pub struct Keys {
        enc: AesKey,
        dec: AesKey,
    }

    pub fn keys(key: &[u8; 32]) -> Box<Keys> {
        let z = || AesKey {
            rd_key: [0; 60],
            rounds: 0,
        };
        let mut k = Box::new(Keys { enc: z(), dec: z() });
        // SAFETY: 32 readable key bytes (bits = 256) and writable AES_KEYs; the calls fail only for a null pointer
        // or another bit count.
        let (a, b) = unsafe {
            (
                aesni_set_encrypt_key(key.as_ptr(), 256, &mut k.enc),
                aesni_set_decrypt_key(key.as_ptr(), 256, &mut k.dec),
            )
        };
        assert_eq!((a, b), (0, 0));
        k
    }

    /// CBC over whole blocks of `data`, in place, from `iv`.
    pub fn cbc(k: &Keys, encrypt: bool, iv: &[u8; 16], data: &mut [u8]) {
        let mut ivec = *iv;
        cbc_chain(k, encrypt, &mut ivec, data);
    }

    /// CBC over whole blocks; `ivec` becomes the IV of the next call (as aesni_cbc_encrypt leaves it), so
    /// calls in a row continue one chain.
    pub fn cbc_chain(k: &Keys, encrypt: bool, ivec: &mut [u8; 16], data: &mut [u8]) {
        debug_assert_eq!(data.len() % 16, 0);
        let p = data.as_mut_ptr();
        let key = if encrypt { &k.enc } else { &k.dec };
        // SAFETY: p points to data.len() bytes (a multiple of 16), read and written in place (aesni_cbc_encrypt
        // allows in == out); key is the schedule for this direction; ivec is 16 writable bytes owned here.
        unsafe {
            aesni_cbc_encrypt(
                p,
                p,
                data.len(),
                key,
                ivec.as_mut_ptr(),
                c_int::from(encrypt),
            )
        };
    }
}

struct Mode {
    padding: Padding,
}

fn check(key: &SymmetricKey) -> Result<()> {
    if !key_ok(key.len()) {
        return Err(Error::InvalidLength {
            what: "key",
            got: key.len(),
            min: KEY_MIN,
            max: KEY_MAX,
        });
    }
    Ok(())
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn iv_of(nonce: &[u8]) -> Result<[u8; 16]> {
    Len::range(NONCE_MIN, NONCE_MAX).check("nonce", nonce.len())?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(nonce);
    Ok(iv)
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn whole_blocks(len: usize) -> Result<()> {
    if len % BLOCK_LEN != 0 {
        return Err(Error::InvalidInput(
            "aes-256-cbc: data is not a multiple of 16 bytes (padding = none)",
        ));
    }
    Ok(())
}

/// The aes-256-cbc crate with the same padding, made once per padding.
fn portable(padding: Padding) -> Result<&'static dyn BlockMode> {
    static NONE: std::sync::OnceLock<Box<dyn BlockMode>> = std::sync::OnceLock::new();
    static PKCS7: std::sync::OnceLock<Box<dyn BlockMode>> = std::sync::OnceLock::new();
    let (cell, name) = match padding {
        Padding::None => (&NONE, "none"),
        Padding::Pkcs7 => (&PKCS7, "pkcs7"),
    };
    if cell.get().is_none() {
        let mut p = Params::new();
        p.set("padding", nextssl_core::Value::Str(name.into()));
        let _ = cell.set(nextssl_algo_aes_256_cbc::new(&p)?);
    }
    cell.get()
        .map(|b| &**b)
        .ok_or(Error::Backend("aes-256-cbc"))
}

/// Keys bound to the assembly, or the portable crate's keyed object.
enum Bound {
    #[cfg(target_arch = "x86_64")]
    Asm(Padding, Box<asm::Keys>),
    Portable(Box<dyn BlockModeKeyed>),
}

fn bind(padding: Padding, key: &SymmetricKey) -> Result<Bound> {
    check(key)?;
    #[cfg(target_arch = "x86_64")]
    if asm::capable() {
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(key.as_bytes());
        return Ok(Bound::Asm(padding, asm::keys(&k)));
    }
    Ok(Bound::Portable(portable(padding)?.with_key(key)?))
}

impl Bound {
    fn encrypt(&self, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(padding, k) => {
                let iv = iv_of(nonce)?;
                let mut buf;
                match padding {
                    Padding::None => {
                        whole_blocks(pt.len())?;
                        buf = pt.to_vec();
                    }
                    Padding::Pkcs7 => {
                        let full = pt.len() - pt.len() % BLOCK_LEN;
                        buf = Vec::with_capacity(full + BLOCK_LEN);
                        buf.extend_from_slice(pt);
                        buf.resize(full + BLOCK_LEN, 0);
                        Pkcs7::raw_pad(&mut buf[full..], pt.len() - full);
                    }
                }
                asm::cbc(k, true, &iv, &mut buf);
                Ok(buf)
            }
            Bound::Portable(kd) => kd.encrypt(nonce, pt),
        }
    }

    fn decrypt(&self, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(padding, k) => {
                let iv = iv_of(nonce)?;
                if *padding == Padding::Pkcs7 && (ct.is_empty() || ct.len() % BLOCK_LEN != 0) {
                    return Err(Error::InvalidInput("aes-256-cbc: invalid padding"));
                }
                whole_blocks(ct.len())?;
                let mut buf = Zeroizing::new(ct.to_vec());
                asm::cbc(k, false, &iv, &mut buf);
                if *padding == Padding::Pkcs7 {
                    let last = buf.len() - BLOCK_LEN;
                    let keep = Pkcs7::raw_unpad(&buf[last..])
                        .map_err(|_| Error::InvalidInput("aes-256-cbc: invalid padding"))?
                        .len();
                    // The padding bytes are wiped before the length is cut (Zeroizing wipes only the length).
                    nextssl_core::Zeroize::zeroize(&mut buf[last + keep..]);
                    buf.truncate(last + keep);
                }
                Ok(buf)
            }
            Bound::Portable(kd) => kd.decrypt(nonce, ct),
        }
    }

    fn in_place(&self, encrypt: bool, nonce: &[u8], buf: &mut [u8]) -> Result<()> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(Padding::None, k) => {
                let iv = iv_of(nonce)?;
                whole_blocks(buf.len())?;
                asm::cbc(k, encrypt, &iv, buf);
                Ok(())
            }
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(Padding::Pkcs7, _) => Err(Error::InvalidInput(if encrypt {
                "encrypt_in_place: this mode changes the length"
            } else {
                "decrypt_in_place: this mode changes the length"
            })),
            Bound::Portable(kd) => {
                if encrypt {
                    kd.encrypt_in_place(nonce, buf)
                } else {
                    kd.decrypt_in_place(nonce, buf)
                }
            }
        }
    }
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(32)),
            nonce: Some(Len::fixed(16)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        bind(self.padding, key)?.encrypt(nonce, pt)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        bind(self.padding, key)?.decrypt(nonce, ct)
    }

    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn BlockModeKeyed + 'a>> {
        Ok(Box::new(bind(self.padding, key)?))
    }
}

/// One CBC chain in pieces of whole blocks (EVP_EncryptUpdate / EVP_DecryptUpdate without padding).
#[cfg(target_arch = "x86_64")]
struct CbcStream<'b> {
    keys: &'b asm::Keys,
    encrypt: bool,
    ivec: [u8; 16],
}

#[cfg(target_arch = "x86_64")]
impl nextssl_core::CipherStream for CbcStream<'_> {
    fn update(&mut self, buf: &mut [u8]) -> Result<()> {
        whole_blocks(buf.len())?;
        if !buf.is_empty() {
            asm::cbc_chain(self.keys, self.encrypt, &mut self.ivec, buf);
        }
        Ok(())
    }
}

impl BlockModeKeyed for Bound {
    fn encrypt(&self, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        Bound::encrypt(self, nonce, pt)
    }

    fn decrypt(&self, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Bound::decrypt(self, nonce, ct)
    }

    fn encrypt_in_place(&self, nonce: &[u8], buf: &mut [u8]) -> Result<()> {
        self.in_place(true, nonce, buf)
    }

    fn decrypt_in_place(&self, nonce: &[u8], buf: &mut [u8]) -> Result<()> {
        self.in_place(false, nonce, buf)
    }

    fn stream<'b>(
        &'b self,
        nonce: &[u8],
        encrypt: bool,
    ) -> Result<Box<dyn nextssl_core::CipherStream + 'b>> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(Padding::None, keys) => Ok(Box::new(CbcStream {
                keys,
                encrypt,
                ivec: iv_of(nonce)?,
            })),
            // padding is applied once, at the end of a message: not a streaming mode here
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(Padding::Pkcs7, _) => Err(Error::Unsupported),
            Bound::Portable(kd) => kd.stream(nonce, encrypt),
        }
    }
}

/// Registry constructor; `padding` = `none` (default) or `pkcs7`.
pub fn new(params: &Params) -> Result<Box<dyn BlockMode>> {
    let padding = match params.opt_str("padding")? {
        None | Some("none") => Padding::None,
        Some("pkcs7") => Padding::Pkcs7,
        Some(_) => return Err(Error::ParamOutOfRange("padding")),
    };
    Ok(Box::new(Mode { padding }))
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

    /// Streaming in pieces gives the bytes of one whole-message pass, both ways.
    // the portable fallback (other targets, no AES-NI) has no streaming form
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn stream_in_pieces_equals_one_pass() {
        let m = new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[0x42; 32], Len::range(0, 64)).unwrap();
        let nonce = [9u8; 16];
        let msg: Vec<u8> = (0..1024u32).map(|i| (i * 31 % 251) as u8).collect();
        let whole = m.encrypt(&k, &nonce, &msg).unwrap();
        let kd = m.with_key(&k).unwrap();
        for pieces in [&[16usize, 32, 48, 160][..], &[1024], &[16]] {
            for encrypt in [true, false] {
                let mut st = kd.stream(&nonce, encrypt).unwrap();
                let (mut buf, want) = if encrypt {
                    (msg.clone(), whole.clone())
                } else {
                    (whole.clone(), msg.clone())
                };
                let mut at = 0;
                for &n in pieces.iter().cycle() {
                    if at == buf.len() {
                        break;
                    }
                    let end = (at + n).min(buf.len());
                    st.update(&mut buf[at..end]).unwrap();
                    at = end;
                }
                assert_eq!(buf, want, "pieces {pieces:?} encrypt {encrypt}");
            }
        }
    }
    #[test]
    fn sizes_match_metadata() {
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.key, Some(Len::fixed(32)));
        assert_eq!(s.nonce, Some(Len::fixed(16)));
        assert_eq!(s.block, Some(Len::fixed(BLOCK_LEN)));
    }

    #[test]
    fn all_kat_files() {
        let (mut n, mut bad) = (0, 0);
        for file in ["acvp-cbc.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "aes-256-cbc-ossl");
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
        assert!(n >= 10, "too few KATs ran: {n}");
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

    /// Same output as the aes-256-cbc crate for both paddings, every length class, keyed and in place.
    #[test]
    fn equals_aes_256_cbc_crate() {
        let data: Vec<u8> = (0..70_000u32).map(|i| (i * 31 + 7) as u8).collect();
        let k = key(&data[100..132]);
        let iv = &data[200..216];
        for pad in ["none", "pkcs7"] {
            let mut p = Params::new();
            p.set("padding", Value::Str(pad.into()));
            let fast = new(&p).unwrap();
            let reference = nextssl_algo_aes_256_cbc::new(&p).unwrap();
            let kd = fast.with_key(&k).unwrap();
            for len in [
                0usize, 1, 15, 16, 17, 31, 32, 33, 255, 256, 1000, 4096, 65_536, 69_999,
            ] {
                let pt = &data[..len];
                let want = reference.encrypt(&k, iv, pt);
                let got = fast.encrypt(&k, iv, pt);
                match want {
                    Ok(ct) => {
                        assert_eq!(got.unwrap(), ct, "{pad} {len}");
                        assert_eq!(kd.encrypt(iv, pt).unwrap(), ct, "keyed {pad} {len}");
                        assert_eq!(&fast.decrypt(&k, iv, &ct).unwrap()[..], pt);
                        assert_eq!(&kd.decrypt(iv, &ct).unwrap()[..], pt);
                        if pad == "none" {
                            let mut b = pt.to_vec();
                            kd.encrypt_in_place(iv, &mut b).unwrap();
                            assert_eq!(b, ct, "in place {len}");
                            kd.decrypt_in_place(iv, &mut b).unwrap();
                            assert_eq!(&b[..], pt);
                        } else {
                            let mut b = ct.clone();
                            assert!(kd.decrypt_in_place(iv, &mut b).is_err());
                            assert_eq!(b, ct, "buffer unchanged on refusal");
                            // A corrupted last block: same padding verdict as the reference.
                            let mut bad = ct.clone();
                            let n = bad.len();
                            bad[n - 1] ^= 0x01;
                            assert_eq!(
                                fast.decrypt(&k, iv, &bad).is_ok(),
                                reference.decrypt(&k, iv, &bad).is_ok(),
                                "padding verdict {len}"
                            );
                        }
                    }
                    Err(_) => assert!(got.is_err(), "{pad} {len} accepted"),
                }
            }
            assert!(fast.decrypt(&k, iv, &[0u8; 17]).is_err());
            assert!(fast.decrypt(&k, iv, &[]).is_ok() == reference.decrypt(&k, iv, &[]).is_ok());
        }
    }
}
