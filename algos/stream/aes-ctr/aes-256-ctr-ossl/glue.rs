//! Adapter: OpenSSL 3.5.6 AES-NI CTR (aesni_ctr32_encrypt_blocks driven by crypto/modes/ctr128.c; symbols renamed
//! `nextssl__aes_256_ctr_ossl__*`) -> nextssl `StreamCipher`. Same algorithm and encodings as `aes-256-ctr`: key
//! 32 bytes, `nonce` = the whole 16-byte initial counter block of NIST SP 800-38A, incremented as a 128-bit
//! big-endian integer (mod 2^128). Inputs of [`PARALLEL_MIN`] bytes and more are split over the CPU's cores; each
//! part starts at the initial block plus its block offset, so the bytes are those of one pass. Without AES-NI,
//! and on targets other than x86_64, the aes-256-ctr crate does the work.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, StreamKeyed, SymmetricKey};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 16;

/// Inputs from this size on are split over threads.
pub const PARALLEL_MIN: usize = 1 << 20;
/// Smallest part a thread gets.
#[cfg(target_arch = "x86_64")]
const PART_MIN: usize = 256 << 10;

/// `counter += blocks` as a 128-bit big-endian integer (mod 2^128).
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn add_blocks(counter: &mut [u8; 16], blocks: u64) {
    let v = u128::from_be_bytes(*counter).wrapping_add(u128::from(blocks));
    *counter = v.to_be_bytes();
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

    impl AesKey {
        /// An empty schedule.
        #[allow(clippy::new_without_default)]
        pub const fn new() -> Self {
            AesKey {
                rd_key: [0; 60],
                rounds: 0,
            }
        }

        /// Writes the AES-256 encryption schedule of `key` (OpenSSL's aesni_set_encrypt_key). Panics on a CPU
        /// without AES-NI: check [`capable`] (`aesni_capable` outside this crate) first.
        #[inline]
        pub fn set_encrypt_key(&mut self, key: &[u8; 32]) {
            assert!(capable());
            // SAFETY: 32 readable key bytes (bits = 256) and a writable AES_KEY, on a CPU with AES-NI; the call
            // fails only for a null pointer or another bit count.
            let rc = unsafe { aesni_set_encrypt_key(key.as_ptr(), 256, self) };
            assert_eq!(rc, 0);
        }
    }

    impl Drop for AesKey {
        fn drop(&mut self) {
            // Sixteen bytes a store: this runs once per message where the key changes per message.
            // SAFETY: rd_key is 240 bytes at the start of a 16-byte aligned struct; any bytes are valid.
            unsafe {
                &mut *self
                    .rd_key
                    .as_mut_ptr()
                    .cast::<[core::arch::x86_64::__m128i; 15]>()
            }
            .zeroize();
            self.rounds = 0;
        }
    }

    extern "C" {
        #[link_name = "nextssl__aes_256_ctr_ossl__nextssl_ossl_aesni_capable"]
        fn aesni_capable() -> c_int;
        #[link_name = "nextssl__aes_256_ctr_ossl__aesni_set_encrypt_key"]
        fn aesni_set_encrypt_key(user_key: *const u8, bits: c_int, key: *mut AesKey) -> c_int;
        #[link_name = "nextssl__aes_256_ctr_ossl__nextssl_ossl_aes_ctr"]
        fn ossl_aes_ctr(i: *const u8, o: *mut u8, len: usize, key: *const AesKey, ivec: *mut u8);
        #[link_name = "nextssl__aes_256_ctr_ossl__nextssl_ossl_aes_ctr_stream"]
        fn ossl_aes_ctr_stream(
            i: *const u8,
            o: *mut u8,
            len: usize,
            key: *const AesKey,
            ivec: *mut u8,
            ecount: *mut u8,
            num: *mut core::ffi::c_uint,
        );
    }

    /// CTR state of one stream: next counter block, unused keystream of a cut block, bytes used of it.
    pub struct CtrState {
        pub ivec: [u8; 16],
        pub ecount: [u8; 16],
        pub num: core::ffi::c_uint,
    }

    impl Drop for CtrState {
        fn drop(&mut self) {
            self.ecount.zeroize();
        }
    }

    pub fn ctr_stream(k: &AesKey, st: &mut CtrState, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let p = data.as_mut_ptr();
        // SAFETY: p/len is the caller's buffer (in == out is allowed by CRYPTO_ctr128_encrypt_ctr32); ivec and
        // ecount are 16-byte arrays and num a valid c_uint, all owned by `st` for the call.
        unsafe {
            ossl_aes_ctr_stream(
                p,
                p,
                data.len(),
                k,
                st.ivec.as_mut_ptr(),
                st.ecount.as_mut_ptr(),
                &mut st.num,
            )
        };
    }

    /// OpenSSL's AESNI_CAPABLE, probed once.
    pub fn capable() -> bool {
        static C: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        // SAFETY: no arguments; runs OpenSSL's CPUID probe and reads its result.
        *C.get_or_init(|| unsafe { aesni_capable() != 0 })
    }

    /// AES-256 encryption key schedule of a 32-byte key.
    pub fn schedule(key: &[u8; 32]) -> Box<AesKey> {
        let mut k = Box::new(AesKey::new());
        k.set_encrypt_key(key);
        k
    }

    /// CTR over `data` in place from counter block `iv`.
    pub fn ctr(k: &AesKey, iv: &[u8; 16], data: &mut [u8]) {
        let mut ivec = *iv;
        let p = data.as_mut_ptr();
        // SAFETY: p points to data.len() bytes, read and written in place (OpenSSL's CTR allows in == out); k is a
        // schedule from aesni_set_encrypt_key; ivec is 16 writable bytes owned here.
        unsafe { ossl_aes_ctr(p, p, data.len(), k, ivec.as_mut_ptr()) };
    }
}

/// OpenSSL's AES-NI key schedule, also used by the aes-256-ctr-linux and aes-256-gcm-linux crates.
#[cfg(target_arch = "x86_64")]
pub use asm::{capable as aesni_capable, AesKey};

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

/// The aes-256-ctr crate, made once.
fn portable() -> Result<&'static dyn StreamCipher> {
    static P: std::sync::OnceLock<Box<dyn StreamCipher>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_aes_256_ctr::new(&Params::new())?);
    }
    P.get().map(|b| &**b).ok_or(Error::Backend("aes-256-ctr"))
}

/// CTR over `data`; from [`PARALLEL_MIN`] bytes on, split into parts run on rayon's thread pool (the threads are
/// started once per process, not per call).
#[cfg(target_arch = "x86_64")]
fn ctr_parallel(k: &asm::AesKey, iv: &[u8; 16], data: &mut [u8]) {
    use rayon::prelude::*;
    if data.len() < PARALLEL_MIN {
        asm::ctr(k, iv, data);
        return;
    }
    let parts = rayon::current_num_threads()
        .min(data.len() / PART_MIN)
        .max(1);
    // Every part but the last is a whole number of blocks, so each part starts on a counter block.
    let part = data.len().div_ceil(parts).div_ceil(16) * 16;
    data.par_chunks_mut(part)
        .enumerate()
        .for_each(|(i, chunk)| {
            let mut c = *iv;
            add_blocks(&mut c, (i * part / 16) as u64);
            asm::ctr(k, &c, chunk);
        });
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
        // Same order of checks as aes-256-ctr: key length, then nonce length, before data is touched.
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
                ctr_parallel(k, &iv_bytes(nonce)?, data);
                Ok(())
            }
            Keyed::Portable(p) => p.apply_keystream(nonce, data),
        }
    }

    fn stream<'b>(&'b self, nonce: &[u8]) -> Result<Box<dyn nextssl_core::CipherStream + 'b>> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Keyed::Asm(k) => Ok(Box::new(CtrStream {
                key: k,
                st: asm::CtrState {
                    ivec: iv_bytes(nonce)?,
                    ecount: [0; 16],
                    num: 0,
                },
            })),
            Keyed::Portable(p) => p.stream(nonce),
        }
    }
}

/// One counter stream in pieces (OpenSSL's ctr128 state: the unused keystream of a cut block is used first).
#[cfg(target_arch = "x86_64")]
struct CtrStream<'b> {
    key: &'b asm::AesKey,
    st: asm::CtrState,
}

#[cfg(target_arch = "x86_64")]
impl nextssl_core::CipherStream for CtrStream<'_> {
    fn update(&mut self, data: &mut [u8]) -> Result<()> {
        asm::ctr_stream(self.key, &mut self.st, data);
        Ok(())
    }
}

/// Registry constructor. AES-256-CTR takes no parameters.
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

    fn key(bytes: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(bytes, Len::range(0, usize::MAX)).unwrap()
    }

    /// Streaming in pieces of awkward lengths gives the bytes of one whole-message pass.
    // the portable fallback (other targets, no AES-NI) has no streaming form
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn stream_in_pieces_equals_one_pass() {
        let c = new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[0x42; 32], Len::range(0, 64)).unwrap();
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
        for file in ["sp800-38a.json", "xcheck-wrap.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "aes-256-ctr-ossl");
            for v in doc["vectors"].as_array().unwrap() {
                let id = v["id"].as_str().unwrap();
                let k = key(&unhex(v["key_hex"].as_str().unwrap()));
                let nonce = unhex(v["nonce_hex"].as_str().unwrap());
                let pt = unhex(v["data_hex"].as_str().unwrap());
                let ct = unhex(v["out_hex"].as_str().unwrap());
                let mut buf = pt.clone();
                c.apply_keystream(&k, &nonce, &mut buf).unwrap();
                assert_eq!(buf, ct, "encrypt {file}/{id}");
                c.apply_keystream(&k, &nonce, &mut buf).unwrap();
                assert_eq!(buf, pt, "decrypt {file}/{id}");
                n += 1;
            }
        }
        assert_eq!(n, 4);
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
        for bad in [0usize, 8, 12, 15, 17, 32] {
            let mut d = [0xAAu8; 20];
            let r = c.apply_keystream(&k, &vec![0u8; bad], &mut d);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "nonce {bad}");
            assert_eq!(d, [0xAAu8; 20]);
        }
        // Empty data is a valid no-op.
        c.apply_keystream(&k, &[0u8; NONCE_LEN], &mut []).unwrap();
    }

    /// Same keystream as the aes-256-ctr crate: short and long inputs, partial blocks, counters that carry out
    /// of the low 32 bits and wrap at 2^128, and inputs long enough to be split over threads; `with_key` too.
    #[test]
    fn equals_aes_256_ctr_crate() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_aes_256_ctr::new(&Params::new()).unwrap();
        let k = key(&(0..32).map(|i| i as u8 * 7 + 1).collect::<Vec<u8>>());
        let kd = fast.with_key(&k).unwrap();
        let ivs: [[u8; 16]; 4] = [
            [0u8; 16],
            [0x5au8; 16],
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0xff, 0xff, 0xff, 0xf0],
            [0xff; 16],
        ];
        let lens = [
            0usize,
            1,
            15,
            16,
            17,
            255,
            256,
            4097,
            65_536,
            (1 << 20) - 1,
            1 << 20,
            (3 << 20) + 13,
        ];
        for iv in ivs {
            for len in lens {
                let pt: Vec<u8> = (0..len).map(|i| (i * 13 + len) as u8).collect();
                let mut a = pt.clone();
                let mut b = pt.clone();
                let mut c = pt.clone();
                fast.apply_keystream(&k, &iv, &mut a).unwrap();
                reference.apply_keystream(&k, &iv, &mut b).unwrap();
                kd.apply_keystream(&iv, &mut c).unwrap();
                assert!(a == b, "differs from aes-256-ctr: len {len}, iv {iv:02x?}");
                assert!(c == b, "with_key differs: len {len}, iv {iv:02x?}");
            }
        }
    }

    /// The 128-bit counter addition that gives each thread its first counter block.
    #[test]
    fn counter_add() {
        let mut c = [0xffu8; 16];
        add_blocks(&mut c, 1);
        assert_eq!(c, [0u8; 16]);
        let mut c = [0u8; 16];
        c[11] = 0xff;
        c[15] = 0xff;
        add_blocks(&mut c, 1 << 40);
        let mut want = [0u8; 16];
        want[10] = 1;
        want[11] = 0xff;
        want[15] = 0xff;
        assert_eq!(c, want);
    }
}
