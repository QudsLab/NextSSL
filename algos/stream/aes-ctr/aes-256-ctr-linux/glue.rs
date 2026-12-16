//! Adapter: the Linux kernel's AES-CTR assembly (lib/crypto/x86/aes-ctr-avx-x86_64.S; symbols renamed
//! `nextssl__aes_256_ctr_linux__*`) -> nextssl `StreamCipher`. Same algorithm and encodings as `aes-256-ctr`: key
//! 32 bytes, `nonce` = the whole 16-byte initial counter block of NIST SP 800-38A, incremented as a 128-bit
//! big-endian integer (mod 2^128).
//!
//! The assembly has one form per vector size; the best one the CPU has is used (VAES with AVX-512, VAES with AVX2,
//! AES-NI with AVX). It counts in the low 64 bits only, so this file splits where they carry, as its header asks.
//! One thread does all of it: memory, not AES, limits long inputs here. Elsewhere the aes-256-ctr-ossl crate does the
//! work.

use nextssl_core::{Params, Result, Sizes, StreamCipher, StreamKeyed, SymmetricKey};

#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
#[allow(unsafe_code)]
mod asm {
    use core::arch::x86_64::_mm_set_epi64x;
    use nextssl_algo_aes_256_ctr_ossl::AesKey;

    /// The fields of the kernel's `struct aes_enckey` that the assembly reads: key length in bytes at offset 0,
    /// round keys at offset 16.
    #[repr(C, align(64))]
    pub struct EncKey {
        len: u32,
        pad: [u32; 3],
        k: AesKey,
    }

    const _: () = assert!(core::mem::offset_of!(EncKey, k) == 16);

    type CtrFn = unsafe extern "sysv64" fn(*mut u8, *const u8, i64, *const u8, *const EncKey);

    extern "sysv64" {
        #[link_name = "nextssl__aes_256_ctr_linux__aes_ctr64_crypt_aesni_avx"]
        fn ctr64_aesni_avx(d: *mut u8, s: *const u8, n: i64, le_ctr: *const u8, k: *const EncKey);
        #[link_name = "nextssl__aes_256_ctr_linux__aes_ctr64_crypt_vaes_avx2"]
        fn ctr64_vaes_avx2(d: *mut u8, s: *const u8, n: i64, le_ctr: *const u8, k: *const EncKey);
        #[link_name = "nextssl__aes_256_ctr_linux__aes_ctr64_crypt_vaes_avx512"]
        fn ctr64_vaes_avx512(d: *mut u8, s: *const u8, n: i64, le_ctr: *const u8, k: *const EncKey);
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
    /// The assembly forms this CPU can run, best first.
    pub fn forms() -> &'static [Ctr] {
        static F: std::sync::OnceLock<Vec<Ctr>> = std::sync::OnceLock::new();
        F.get_or_init(|| {
            let mut v = Vec::new();
            if !nextssl_algo_aes_256_ctr_ossl::aesni_capable()
                || !std::arch::is_x86_feature_detected!("avx")
            {
                return v;
            }
            let (ebx, ecx, zmm) = leaf7();
            let vaes = ecx & (1 << 9) != 0;
            // BMI2 (EBX 8), AVX512F (16), AVX512BW (30), AVX512VL (31)
            let avx512 = 1 << 8 | 1 << 16 | 1 << 30 | 1 << 31;
            if vaes && zmm && ebx & avx512 == avx512 {
                v.push(Ctr(ctr64_vaes_avx512));
            }
            if vaes && std::arch::is_x86_feature_detected!("avx2") {
                v.push(Ctr(ctr64_vaes_avx2));
            }
            v.push(Ctr(ctr64_aesni_avx));
            v
        })
    }

    /// The schedule of a 32-byte key. Only call when [`forms`] is not empty.
    pub fn schedule(key: &[u8; 32]) -> Box<EncKey> {
        let mut k = Box::new(EncKey {
            len: 32,
            pad: [0; 3],
            k: AesKey::new(),
        });
        k.k.set_encrypt_key(key);
        k
    }

    /// One assembly form; made only by [`forms`], for a CPU that has its instructions.
    #[derive(Clone, Copy)]
    pub struct Ctr(CtrFn);

    impl Ctr {
        /// CTR over `data` in place from counter `ctr`; returns the counter after the last (possibly cut) block.
        #[inline]
        pub fn run(self, k: &EncKey, mut ctr: u128, mut data: &mut [u8]) -> u128 {
            while !data.is_empty() {
                // Blocks left before the low 64 bits carry (0 stands for 2^64, never reached).
                let room = (ctr as u64).wrapping_neg();
                let mut n = data.len();
                if room != 0 && n.div_ceil(16) as u64 > room {
                    n = room as usize * 16;
                }
                let (part, rest) = data.split_at_mut(n);
                // One 16-byte store: the assembly loads it as one vector (two 8-byte stores would stall the load).
                // SAFETY: SSE2 is part of every x86_64 CPU.
                #[allow(unused_unsafe)]
                let le = unsafe { _mm_set_epi64x((ctr >> 64) as i64, ctr as i64) };
                let p = part.as_mut_ptr();
                // SAFETY: p is n bytes read and written in place (the assembly allows dst == src); le is the
                // 16-byte counter; k is a 32-byte key's schedule; the CPU has the instructions (see `forms`). n is
                // a multiple of 16 except for the last part, and at most isize::MAX.
                unsafe { (self.0)(p, p, n as i64, core::ptr::from_ref(&le).cast(), k) };
                ctr = ctr.wrapping_add(n.div_ceil(16) as u128);
                data = rest;
            }
            ctr
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
fn counter(nonce: &[u8]) -> Result<u128> {
    nextssl_core::Len::fixed(16).check("nonce", nonce.len())?;
    let mut n = [0u8; 16];
    n.copy_from_slice(nonce);
    Ok(u128::from_be_bytes(n))
}

struct Cipher {
    /// The aes-256-ctr-ossl crate, for CPUs and targets without the assembly.
    other: Box<dyn StreamCipher>,
}

impl StreamCipher for Cipher {
    fn sizes(&self) -> Sizes {
        self.other.sizes()
    }

    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        // Same order of checks as aes-256-ctr: key length, then nonce length, before data is touched.
        self.with_key(key)?.apply_keystream(nonce, data)
    }

    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn StreamKeyed + 'a>> {
        #[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
        if let Some(f) = asm::forms().first() {
            nextssl_core::Len::fixed(32).check("key", key.len())?;
            let mut k = zeroize::Zeroizing::new([0u8; 32]);
            k.copy_from_slice(key.as_bytes());
            return Ok(Box::new(Keyed {
                f: *f,
                k: asm::schedule(&k),
            }));
        }
        self.other.with_key(key)
    }
}

#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
struct Keyed {
    f: asm::Ctr,
    k: Box<asm::EncKey>,
}

#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
impl StreamKeyed for Keyed {
    fn apply_keystream(&self, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        self.f.run(&self.k, counter(nonce)?, data);
        Ok(())
    }

    fn stream<'b>(&'b self, nonce: &[u8]) -> Result<Box<dyn nextssl_core::CipherStream + 'b>> {
        Ok(Box::new(Stream {
            f: self.f,
            k: &self.k,
            ctr: counter(nonce)?,
            buf: zeroize::Zeroizing::new([0; AHEAD]),
            pos: 0,
            end: 0,
            short: false,
        }))
    }
}

/// Keystream made ahead for a stream of short updates, bytes (whole blocks).
#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
const AHEAD: usize = 512;
/// Updates from this size on are en/decrypted directly, without the buffer.
#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
const DIRECT: usize = 256;

/// One counter stream in pieces. Keystream that is made but not yet used is used first. The first short update makes
/// only the blocks it needs; when more short ones follow, [`AHEAD`] bytes are made at a time, so a call into the
/// assembly is shared by many of them.
#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
struct Stream<'b> {
    f: asm::Ctr,
    k: &'b asm::EncKey,
    /// The next counter block.
    ctr: u128,
    /// Keystream: the bytes `pos..end` are not used yet.
    buf: zeroize::Zeroizing<[u8; AHEAD]>,
    pos: usize,
    end: usize,
    /// A short update has been seen.
    short: bool,
}

#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
impl Stream<'_> {
    /// XORs as much of `data` as the unused keystream covers; returns the rest.
    #[inline]
    fn take_ahead<'d>(&mut self, data: &'d mut [u8]) -> &'d mut [u8] {
        let n = data.len().min(self.end - self.pos);
        let (head, rest) = data.split_at_mut(n);
        for (d, k) in head.iter_mut().zip(&self.buf[self.pos..self.pos + n]) {
            *d ^= k;
        }
        self.pos += n;
        rest
    }
}

#[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
impl nextssl_core::CipherStream for Stream<'_> {
    fn update(&mut self, data: &mut [u8]) -> Result<()> {
        let mut data = self.take_ahead(data);
        if data.len() >= DIRECT {
            let whole = data.len() / 16 * 16;
            let (blocks, tail) = data.split_at_mut(whole);
            self.ctr = self.f.run(self.k, self.ctr, blocks);
            data = tail;
        }
        if !data.is_empty() {
            self.end = if self.short {
                AHEAD
            } else {
                data.len().next_multiple_of(16)
            };
            self.short = true;
            self.pos = 0;
            let ks = &mut self.buf[..self.end];
            ks.fill(0);
            self.ctr = self.f.run(self.k, self.ctr, ks);
            self.take_ahead(data);
        }
        Ok(())
    }
}

/// Registry constructor. AES-256-CTR takes no parameters.
pub fn new(params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Cipher {
        other: nextssl_algo_aes_256_ctr_ossl::new(params)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::{Error, Len};
    use serde_json::Value as J;
    use std::path::PathBuf;

    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 16;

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
    #[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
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
            &[3, 255, 256, 257, 1, 511, 513],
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
            assert_eq!(doc["algorithm"], "aes-256-ctr-linux");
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
    /// of the low 32 bits and wrap at 2^128, and long inputs; `with_key` too.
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

    /// Every assembly form this CPU can run (not only the best one) equals the aes-256-ctr crate, also where the
    /// low 64 bits of the counter carry and where all 128 bits wrap.
    #[cfg(all(target_arch = "x86_64", not(target_vendor = "apple")))]
    #[test]
    fn every_form_equals_reference() {
        let reference = nextssl_algo_aes_256_ctr::new(&Params::new()).unwrap();
        eprintln!("{} assembly forms on this CPU", asm::forms().len());
        if asm::forms().is_empty() {
            return;
        }
        let raw = [0x3cu8; 32];
        let k = asm::schedule(&raw);
        for f in asm::forms() {
            for ctr in [
                0u128,
                (7 << 64) | u128::from(u64::MAX - 2),
                (u128::from(u64::MAX) << 64) | u128::from(u64::MAX - 5),
                u128::MAX,
            ] {
                for len in [0usize, 1, 16, 47, 48, 49, 64, 80, 96, 97, 255, 1024, 4099] {
                    let pt: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
                    let (mut a, mut b) = (pt.clone(), pt);
                    let next = f.run(&k, ctr, &mut a);
                    reference
                        .apply_keystream(&key(&raw), &ctr.to_be_bytes(), &mut b)
                        .unwrap();
                    assert_eq!(a, b, "len {len} ctr {ctr:x}");
                    assert_eq!(next, ctr.wrapping_add(len.div_ceil(16) as u128));
                }
            }
        }
    }
}
