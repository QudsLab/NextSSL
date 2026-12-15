//! aes-256-cfb-ossl: AES-256-CFB with OpenSSL 3.5.6's AES-NI assembly (aesni_encrypt, aesni-x86_64.pl) as the block
//! function of OpenSSL's CFB driver (crypto/modes/cfb128.c, CRYPTO_cfb128_encrypt), as OpenSSL's provider runs AES-CFB with
//! AES-NI (cipher_aes_hw.c: generic cfb128 over aesni_encrypt). Same encodings and KAT files as aes-256-cfb; a
//! differential test checks it equals aes-256-cfb. On other targets and CPUs without AES-NI it runs the aes-256-cfb
//! crate. Streaming (key and IV set once, pieces of any length) keeps OpenSSL's `num` and IV state.

use nextssl_core::{
    BlockMode, BlockModeKeyed, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing,
};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 16;
const BLOCK_LEN: usize = 16;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod asm {
    use core::ffi::c_int;
    use zeroize::Zeroize;

    /// OpenSSL's AES_KEY (include/openssl/aes.h): 60 round-key words and the round count.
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
        #[link_name = "nextssl__aes_256_cfb_ossl__nextssl_ossl_aesni_capable"]
        fn aesni_capable() -> c_int;
        #[link_name = "nextssl__aes_256_cfb_ossl__aesni_set_encrypt_key"]
        fn aesni_set_encrypt_key(user_key: *const u8, bits: c_int, key: *mut AesKey) -> c_int;
        #[link_name = "nextssl__aes_256_cfb_ossl__nextssl_ossl_aes_cfb"]
        fn ossl_aes_cfb(
            i: *const u8,
            o: *mut u8,
            len: usize,
            key: *const AesKey,
            ivec: *mut u8,
            num: *mut c_int,
            enc: c_int,
        );
    }

    pub fn capable() -> bool {
        static C: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        // SAFETY: no arguments; runs OpenSSL's CPUID probe and reads its result.
        *C.get_or_init(|| unsafe { aesni_capable() != 0 })
    }

    pub fn schedule(key: &[u8; 32]) -> Box<AesKey> {
        let mut k = Box::new(AesKey {
            rd_key: [0; 60],
            rounds: 0,
        });
        // SAFETY: 32 readable key bytes (bits = 256) and a writable AES_KEY; the call fails only for a null
        // pointer or another bit count, neither of which happens here.
        let rc = unsafe { aesni_set_encrypt_key(key.as_ptr(), 256, &mut *k) };
        assert_eq!(rc, 0);
        k
    }

    /// CFB state between calls: the feedback block and how many of its bytes are used (OpenSSL's `num`).
    pub struct State {
        pub ivec: [u8; 16],
        pub num: c_int,
    }

    impl Drop for State {
        fn drop(&mut self) {
            self.ivec.zeroize();
            self.num = 0;
        }
    }

    pub fn run(k: &AesKey, st: &mut State, encrypt: bool, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let p = data.as_mut_ptr();
        // SAFETY: p points to data.len() bytes, read and written in place (OpenSSL's CRYPTO_cfb128_encrypt allows in == out);
        // k is an AES-NI encryption schedule; ivec is 16 writable bytes and num a valid int in 0..16, both owned
        // by `st` for the call.
        unsafe {
            ossl_aes_cfb(
                p,
                p,
                data.len(),
                k,
                st.ivec.as_mut_ptr(),
                &mut st.num,
                c_int::from(encrypt),
            )
        };
    }
}

struct Mode;

fn key_bytes(key: &SymmetricKey) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    Len::fixed(KEY_LEN).check("key", key.len())?;
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    k.copy_from_slice(key.as_bytes());
    Ok(k)
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn iv_bytes(nonce: &[u8]) -> Result<[u8; NONCE_LEN]> {
    Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(nonce);
    Ok(n)
}

/// The aes-256-cfb crate, for targets and CPUs without this crate's assembly.
fn portable() -> Result<&'static dyn BlockMode> {
    static P: std::sync::OnceLock<Box<dyn BlockMode>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_aes_256_cfb::new(&Params::new())?);
    }
    P.get().map(|b| &**b).ok_or(Error::Backend("aes-256-cfb"))
}

enum Bound {
    #[cfg(target_arch = "x86_64")]
    Asm(Box<asm::AesKey>),
    Portable(Box<dyn BlockModeKeyed>),
}

fn bind(key: &SymmetricKey) -> Result<Bound> {
    let k = key_bytes(key)?;
    #[cfg(target_arch = "x86_64")]
    if asm::capable() {
        return Ok(Bound::Asm(asm::schedule(&k)));
    }
    drop(k);
    Ok(Bound::Portable(portable()?.with_key(key)?))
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
        bind(key)?.encrypt(nonce, pt)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        bind(key)?.decrypt(nonce, ct)
    }

    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn BlockModeKeyed + 'a>> {
        Ok(Box::new(bind(key)?))
    }
}

impl BlockModeKeyed for Bound {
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
            Bound::Asm(k) => {
                let mut st = asm::State {
                    ivec: iv_bytes(nonce)?,
                    num: 0,
                };
                asm::run(k, &mut st, true, buf);
                Ok(())
            }
            Bound::Portable(kd) => kd.encrypt_in_place(nonce, buf),
        }
    }

    fn decrypt_in_place(&self, nonce: &[u8], buf: &mut [u8]) -> Result<()> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(k) => {
                let mut st = asm::State {
                    ivec: iv_bytes(nonce)?,
                    num: 0,
                };
                asm::run(k, &mut st, false, buf);
                Ok(())
            }
            Bound::Portable(kd) => kd.decrypt_in_place(nonce, buf),
        }
    }

    fn stream<'b>(
        &'b self,
        nonce: &[u8],
        encrypt: bool,
    ) -> Result<Box<dyn nextssl_core::CipherStream + 'b>> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Bound::Asm(k) => Ok(Box::new(CfbStream {
                key: k,
                encrypt,
                st: asm::State {
                    ivec: iv_bytes(nonce)?,
                    num: 0,
                },
            })),
            Bound::Portable(kd) => kd.stream(nonce, encrypt),
        }
    }
}

/// One CFB-128 message in pieces of any length (OpenSSL's cfb128 state: feedback block and `num`).
#[cfg(target_arch = "x86_64")]
struct CfbStream<'b> {
    key: &'b asm::AesKey,
    encrypt: bool,
    st: asm::State,
}

#[cfg(target_arch = "x86_64")]
impl nextssl_core::CipherStream for CfbStream<'_> {
    fn update(&mut self, buf: &mut [u8]) -> Result<()> {
        asm::run(self.key, &mut self.st, self.encrypt, buf);
        Ok(())
    }
}

pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode))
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
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.key, Some(Len::fixed(KEY_LEN)));
        assert_eq!(s.nonce, Some(Len::fixed(NONCE_LEN)));
        assert_eq!(s.block, Some(Len::fixed(BLOCK_LEN)));
    }

    #[test]
    fn all_kat_files() {
        let m = new(&Params::new()).unwrap();
        let mut n = 0;
        for file in ["acvp-cfb.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "aes-256-cfb-ossl");
            for v in doc["vectors"].as_array().unwrap() {
                let id = v["id"].as_str().unwrap();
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
        }
        assert!(n >= 10, "too few KATs ran: {n}");
    }

    #[test]
    fn rejects_bad_lengths() {
        let m = new(&Params::new()).unwrap();
        let data = [1u8; 32];
        for bad in [0usize, 16, 24, 31, 33] {
            let r = m.encrypt(&key(&vec![1u8; bad]), &[0u8; NONCE_LEN], &data);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "key {bad}");
        }
        let k = key(&[9u8; KEY_LEN]);
        for bad in [0usize, 12, 15, 17] {
            let r = m.encrypt(&k, &vec![0u8; bad], &data);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "nonce {bad}");
        }
    }

    /// Same bytes as the aes-256-cfb crate (RustCrypto) for every length 0..=300 and two keys, both ways.
    #[test]
    fn equals_aes_256_cfb_crate() {
        let m = new(&Params::new()).unwrap();
        let r = nextssl_algo_aes_256_cfb::new(&Params::new()).unwrap();
        for seed in [1u8, 0xC3] {
            let k = key(&[seed; 32]);
            let nonce = [seed ^ 0x5A; 16];
            for len in 0..=300usize {
                let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(seed)).collect();
                let ct = m.encrypt(&k, &nonce, &data).unwrap();
                assert_eq!(
                    ct,
                    r.encrypt(&k, &nonce, &data).unwrap(),
                    "encrypt len {len}"
                );
                assert_eq!(
                    &m.decrypt(&k, &nonce, &ct).unwrap()[..],
                    &data[..],
                    "decrypt len {len}"
                );
            }
        }
    }

    /// Streaming in pieces gives the bytes of one whole-message pass, both ways.
    // the portable fallback (other targets, no AES-NI) has no streaming form
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn stream_in_pieces_equals_one_pass() {
        let m = new(&Params::new()).unwrap();
        let k = key(&[0x42; 32]);
        let nonce = [9u8; 16];
        let msg: Vec<u8> = (0..3000u32).map(|i| (i * 31 % 251) as u8).collect();
        let whole = m.encrypt(&k, &nonce, &msg).unwrap();
        let kd = m.with_key(&k).unwrap();
        for pieces in [
            &[1usize, 15, 16, 17, 63, 64, 65, 200][..],
            &[3000],
            &[16, 16, 32, 7, 1],
        ] {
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
}
