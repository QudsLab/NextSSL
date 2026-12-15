//! aes-256-ofb-ossl: AES-256-OFB with OpenSSL 3.5.6's AES-NI assembly (aesni_encrypt, aesni-x86_64.pl) as the block
//! function of OpenSSL's OFB driver (crypto/modes/ofb128.c, CRYPTO_ofb128_encrypt), as OpenSSL's provider runs AES-OFB with
//! AES-NI (cipher_aes_hw.c: generic ofb128 over aesni_encrypt). Same encodings and KAT files as aes-256-ofb; a
//! differential test checks it equals aes-256-ofb. On other targets and CPUs without AES-NI it runs the aes-256-ofb
//! crate. Streaming (key and IV set once, pieces of any length) keeps OpenSSL's `num` and IV state.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, StreamKeyed, SymmetricKey};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 16;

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
        #[link_name = "nextssl__aes_256_ofb_ossl__nextssl_ossl_aesni_capable"]
        fn aesni_capable() -> c_int;
        #[link_name = "nextssl__aes_256_ofb_ossl__aesni_set_encrypt_key"]
        fn aesni_set_encrypt_key(user_key: *const u8, bits: c_int, key: *mut AesKey) -> c_int;
        #[link_name = "nextssl__aes_256_ofb_ossl__nextssl_ossl_aes_ofb"]
        fn ossl_aes_ofb(
            i: *const u8,
            o: *mut u8,
            len: usize,
            key: *const AesKey,
            ivec: *mut u8,
            num: *mut c_int,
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

    /// OFB state between calls: the feedback block and how many of its bytes are used (OpenSSL's `num`).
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

    pub fn run(k: &AesKey, st: &mut State, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let p = data.as_mut_ptr();
        // SAFETY: p points to data.len() bytes, read and written in place (OpenSSL's CRYPTO_ofb128_encrypt allows in == out);
        // k is an AES-NI encryption schedule; ivec is 16 writable bytes and num a valid int in 0..16, both owned
        // by `st` for the call.
        unsafe { ossl_aes_ofb(p, p, data.len(), k, st.ivec.as_mut_ptr(), &mut st.num) };
    }
}

struct Cipher;

fn key_bytes(key: &SymmetricKey) -> Result<zeroize::Zeroizing<[u8; KEY_LEN]>> {
    Len::fixed(KEY_LEN).check("key", key.len())?;
    let mut k = zeroize::Zeroizing::new([0u8; KEY_LEN]);
    k.copy_from_slice(key.as_bytes());
    Ok(k)
}

fn iv_bytes(nonce: &[u8]) -> Result<[u8; NONCE_LEN]> {
    Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(nonce);
    Ok(n)
}

/// The aes-256-ofb crate, for targets and CPUs without this crate's assembly.
fn portable() -> Result<&'static dyn StreamCipher> {
    static P: std::sync::OnceLock<Box<dyn StreamCipher>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_aes_256_ofb::new(&Params::new())?);
    }
    P.get().map(|b| &**b).ok_or(Error::Backend("aes-256-ofb"))
}

impl StreamCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            ..Sizes::NONE
        }
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        key_bytes(key)?;
        iv_bytes(nonce)?;
        self.with_key(key)?.apply_keystream(nonce, data)
    }

    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn StreamKeyed + 'a>> {
        let k = key_bytes(key)?;
        #[cfg(target_arch = "x86_64")]
        if asm::capable() {
            return Ok(Box::new(Keyed::Asm(asm::schedule(&k))));
        }
        drop(k);
        Ok(Box::new(Keyed::Portable(portable()?.with_key(key)?)))
    }
}

enum Keyed<'a> {
    #[cfg(target_arch = "x86_64")]
    Asm(Box<asm::AesKey>),
    Portable(Box<dyn StreamKeyed + 'a>),
}

impl StreamKeyed for Keyed<'_> {
    fn apply_keystream(&self, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Keyed::Asm(k) => {
                let mut st = asm::State {
                    ivec: iv_bytes(nonce)?,
                    num: 0,
                };
                asm::run(k, &mut st, data);
                Ok(())
            }
            Keyed::Portable(p) => p.apply_keystream(nonce, data),
        }
    }

    fn stream<'b>(&'b self, nonce: &[u8]) -> Result<Box<dyn nextssl_core::CipherStream + 'b>> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Keyed::Asm(k) => Ok(Box::new(OfbStream {
                key: k,
                st: asm::State {
                    ivec: iv_bytes(nonce)?,
                    num: 0,
                },
            })),
            Keyed::Portable(p) => p.stream(nonce),
        }
    }
}

/// One OFB keystream in pieces (OpenSSL's ofb128 state: the unused keystream of a cut block is used first).
#[cfg(target_arch = "x86_64")]
struct OfbStream<'b> {
    key: &'b asm::AesKey,
    st: asm::State,
}

#[cfg(target_arch = "x86_64")]
impl nextssl_core::CipherStream for OfbStream<'_> {
    fn update(&mut self, data: &mut [u8]) -> Result<()> {
        asm::run(self.key, &mut self.st, data);
        Ok(())
    }
}

pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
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
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.key, Some(Len::fixed(KEY_LEN)));
        assert_eq!(s.nonce, Some(Len::fixed(NONCE_LEN)));
    }

    #[test]
    fn all_kat_files() {
        let c = new(&Params::new()).unwrap();
        let mut n = 0;
        for file in ["acvp-ofb.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "aes-256-ofb-ossl");
            for v in doc["vectors"].as_array().unwrap() {
                let id = v["id"].as_str().unwrap();
                let k = key(&unhex(v["key_hex"].as_str().unwrap()));
                let nonce = unhex(v["nonce_hex"].as_str().unwrap());
                let offset = v.get("offset").and_then(J::as_u64).unwrap_or(0) as usize;
                let pt = unhex(v["data_hex"].as_str().unwrap());
                let ct = unhex(v["out_hex"].as_str().unwrap());
                // `offset` bytes of keystream are skipped by processing that many zero bytes first.
                let mut buf = vec![0u8; offset];
                buf.extend_from_slice(&pt);
                c.apply_keystream(&k, &nonce, &mut buf).unwrap();
                assert_eq!(&buf[offset..], &ct[..], "encrypt {file}/{id}");
                let mut back = vec![0u8; offset];
                back.extend_from_slice(&ct);
                c.apply_keystream(&k, &nonce, &mut back).unwrap();
                assert_eq!(&back[offset..], &pt[..], "decrypt {file}/{id}");
                n += 1;
            }
        }
        assert!(n >= 10, "too few KATs ran: {n}");
    }

    #[test]
    fn rejects_bad_lengths_without_touching_data() {
        let c = new(&Params::new()).unwrap();
        for bad in [0usize, 16, 24, 31, 33] {
            let mut d = [0xAAu8; 20];
            let r = c.apply_keystream(&key(&vec![1u8; bad]), &[0u8; NONCE_LEN], &mut d);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "key {bad}");
            assert_eq!(d, [0xAAu8; 20]);
        }
        let k = key(&[1u8; KEY_LEN]);
        for bad in [0usize, 12, 15, 17] {
            let mut d = [0xAAu8; 20];
            let r = c.apply_keystream(&k, &vec![0u8; bad], &mut d);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "nonce {bad}");
            assert_eq!(d, [0xAAu8; 20]);
        }
        c.apply_keystream(&k, &[0u8; NONCE_LEN], &mut []).unwrap();
    }

    /// Same bytes as the aes-256-ofb crate (RustCrypto) for every length 0..=300 and two keys.
    #[test]
    fn equals_aes_256_ofb_crate() {
        let c = new(&Params::new()).unwrap();
        let r = nextssl_algo_aes_256_ofb::new(&Params::new()).unwrap();
        for seed in [1u8, 0xC3] {
            let k = key(&[seed; 32]);
            let nonce = [seed ^ 0x5A; 16];
            for len in 0..=300usize {
                let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(seed)).collect();
                let (mut a, mut b) = (data.clone(), data.clone());
                c.apply_keystream(&k, &nonce, &mut a).unwrap();
                r.apply_keystream(&k, &nonce, &mut b).unwrap();
                assert_eq!(a, b, "len {len}");
            }
        }
    }

    /// Streaming in pieces of awkward lengths gives the bytes of one whole-message pass.
    // the portable fallback (other targets, no AES-NI) has no streaming form
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn stream_in_pieces_equals_one_pass() {
        let c = new(&Params::new()).unwrap();
        let k = key(&[0x42; 32]);
        let nonce = [9u8; 16];
        let msg: Vec<u8> = (0..3000u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut whole = msg.clone();
        c.apply_keystream(&k, &nonce, &mut whole).unwrap();
        let kd = c.with_key(&k).unwrap();
        for pieces in [
            &[1usize, 15, 16, 17, 63, 64, 65, 200][..],
            &[3000],
            &[16, 16, 32, 7, 1],
        ] {
            let mut st = kd.stream(&nonce).unwrap();
            let mut buf = msg.clone();
            let mut at = 0;
            for &n in pieces.iter().cycle() {
                if at == buf.len() {
                    break;
                }
                let end = (at + n).min(buf.len());
                st.update(&mut buf[at..end]).unwrap();
                at = end;
            }
            assert_eq!(buf, whole, "pieces {pieces:?}");
        }
    }
}
