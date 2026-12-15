//! Adapter: OpenSSL 3.5.6 x86_64 ChaCha20 assembly (ChaCha20_ctr32; symbols renamed `nextssl__chacha20_ossl__*`)
//! -> nextssl `StreamCipher`. Same algorithm, encodings and parameter as `chacha20` (RFC 8439): key 32 bytes, nonce
//! 12 bytes, `initial_counter` (u32, default 0) the first 64-byte block's counter; the same keystream limit as
//! the chacha20 crate (the last usable block is counter 2^32 - 2). Inputs of [`PARALLEL_MIN`] bytes and more are
//! split over the CPU's cores; each part starts at the initial counter plus its block offset, so the bytes are
//! those of one pass. On targets other than x86_64 the chacha20 crate does the work.

#[cfg(target_arch = "x86_64")]
use nextssl_core::Error;
use nextssl_core::{Len, Params, Result, Sizes, StreamCipher, StreamKeyed, SymmetricKey};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
#[cfg(target_arch = "x86_64")]
const BLOCK_LEN: u64 = 64;
/// As the chacha20 crate: counters 0 ..= 2^32 - 2 are usable.
#[cfg(target_arch = "x86_64")]
const COUNTER_SPACE: u64 = (1 << 32) - 1;

/// Inputs from this size on are split over threads.
pub const PARALLEL_MIN: usize = 1 << 20;
/// Smallest part a thread gets (a whole number of blocks).
#[cfg(target_arch = "x86_64")]
const PART_MIN: usize = 256 << 10;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod asm {
    extern "C" {
        #[link_name = "nextssl__chacha20_ossl__OPENSSL_cpuid_setup"]
        fn cpuid_setup();
        #[link_name = "nextssl__chacha20_ossl__ChaCha20_ctr32"]
        fn chacha20_ctr32(
            out: *mut u8,
            inp: *const u8,
            len: usize,
            key: *const u32,
            counter: *const u32,
        );
    }

    /// OpenSSL's CPU probe, run once before the first ChaCha20_ctr32 call (it picks the code path from it).
    fn setup() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        // SAFETY: no arguments; fills OPENSSL_ia32cap_P (renamed, private to this crate) from CPUID. Once makes
        // the single write happen before any reader.
        ONCE.call_once(|| unsafe { cpuid_setup() });
    }

    /// ChaCha20 over `data` in place: `key` the eight little-endian key words, `counter` = [block counter, the
    /// three little-endian nonce words]. The caller keeps counter + blocks within 2^32 - 1.
    pub fn xor(key: &[u32; 8], counter: &[u32; 4], data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        setup();
        let p = data.as_mut_ptr();
        // SAFETY: p points to data.len() bytes, read and written in place (ChaCha20_ctr32 allows out == inp); key
        // is 8 and counter 4 readable words. The assembly keeps no pointer after it returns.
        unsafe { chacha20_ctr32(p, p, data.len(), key.as_ptr(), counter.as_ptr()) };
    }
}

struct Cipher {
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    initial_counter: u32,
    /// The chacha20 crate with the same parameter (targets without the assembly).
    #[cfg(not(target_arch = "x86_64"))]
    portable: Box<dyn StreamCipher>,
}

fn check(key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
    Len::fixed(KEY_LEN).check("key", key.len())?;
    Len::fixed(NONCE_LEN).check("nonce", nonce.len())
}

/// The chacha20 crate's keystream limit, checked before data is touched.
#[cfg(target_arch = "x86_64")]
fn check_limit(initial_counter: u32, len: usize) -> Result<()> {
    let blocks_needed = u64::try_from(len)
        .map_err(|_| Error::InvalidInput("chacha20: input too long"))?
        .div_ceil(BLOCK_LEN);
    let blocks_left = COUNTER_SPACE - u64::from(initial_counter);
    if blocks_needed > blocks_left {
        return Err(Error::InvalidInput("chacha20: keystream limit exceeded"));
    }
    Ok(())
}

/// RFC 8439 little-endian words of a 4-byte-multiple slice.
#[cfg(target_arch = "x86_64")]
fn words<const N: usize>(b: &[u8]) -> [u32; N] {
    let mut w = [0u32; N];
    for (o, c) in w.iter_mut().zip(b.chunks_exact(4)) {
        *o = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    w
}

/// ChaCha20 over `data`; from [`PARALLEL_MIN`] bytes on split into parts run on rayon's thread pool (started once
/// per process, not per call). Limits are checked by the caller.
#[cfg(target_arch = "x86_64")]
fn xor_parallel(key: &[u32; 8], nonce: &[u8], initial_counter: u32, data: &mut [u8]) {
    use rayon::prelude::*;
    let n: [u32; 3] = words(nonce);
    let counter = |blocks: usize| [initial_counter + blocks as u32, n[0], n[1], n[2]];
    if data.len() < PARALLEL_MIN {
        asm::xor(key, &counter(0), data);
        return;
    }
    let parts = rayon::current_num_threads()
        .min(data.len() / PART_MIN)
        .max(1);
    // Every part but the last is a whole number of blocks, so each part starts on a block boundary.
    let part = data.len().div_ceil(parts).div_ceil(64) * 64;
    data.par_chunks_mut(part)
        .enumerate()
        .for_each(|(i, chunk)| asm::xor(key, &counter(i * part / 64), chunk));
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
        check(key, nonce)?;
        self.with_key(key)?.apply_keystream(nonce, data)
    }

    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn StreamKeyed + 'a>> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        #[cfg(target_arch = "x86_64")]
        {
            Ok(Box::new(Keyed {
                key: zeroize_words(words(key.as_bytes())),
                initial_counter: self.initial_counter,
            }))
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            self.portable.with_key(key)
        }
    }
}

/// Key words, wiped on drop.
#[cfg(target_arch = "x86_64")]
struct KeyWords([u32; 8]);

#[cfg(target_arch = "x86_64")]
impl Drop for KeyWords {
    fn drop(&mut self) {
        nextssl_core::Zeroize::zeroize(&mut self.0);
    }
}

#[cfg(target_arch = "x86_64")]
fn zeroize_words(w: [u32; 8]) -> KeyWords {
    KeyWords(w)
}

#[cfg(target_arch = "x86_64")]
struct Keyed {
    key: KeyWords,
    initial_counter: u32,
}

#[cfg(target_arch = "x86_64")]
impl StreamKeyed for Keyed {
    fn apply_keystream(&self, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        check_limit(self.initial_counter, data.len())?;
        xor_parallel(&self.key.0, nonce, self.initial_counter, data);
        Ok(())
    }

    fn stream<'b>(&'b self, nonce: &[u8]) -> Result<Box<dyn nextssl_core::CipherStream + 'b>> {
        Len::fixed(NONCE_LEN).check("nonce", nonce.len())?;
        let n: [u32; 3] = words(nonce);
        Ok(Box::new(Stream {
            key: &self.key.0,
            counter: [self.initial_counter, n[0], n[1], n[2]],
            left: (COUNTER_SPACE - u64::from(self.initial_counter)) * BLOCK_LEN,
            buf: [0; 64],
            partial: 0,
        }))
    }
}

/// One keystream used in pieces: the keystream of a block cut by an `update` is kept in `buf` and used
/// first by the next one, as OpenSSL's provider does (cipher_chacha20_hw.c, chacha20_cipher). The
/// RFC 8439 counter is 32 bits: a stream that would pass its last block is an error, never a wrap.
#[cfg(target_arch = "x86_64")]
struct Stream<'b> {
    key: &'b [u32; 8],
    counter: [u32; 4],
    /// keystream bytes still allowed, counting the unused rest of `buf`
    left: u64,
    buf: [u8; 64],
    /// bytes of `buf` already used (0 = no block cut)
    partial: usize,
}

#[cfg(target_arch = "x86_64")]
impl Drop for Stream<'_> {
    fn drop(&mut self) {
        nextssl_core::Zeroize::zeroize(&mut self.buf);
    }
}

#[cfg(target_arch = "x86_64")]
impl nextssl_core::CipherStream for Stream<'_> {
    fn update(&mut self, data: &mut [u8]) -> Result<()> {
        let len = u64::try_from(data.len())
            .map_err(|_| Error::InvalidInput("chacha20: input too long"))?;
        if len > self.left {
            return Err(Error::InvalidInput("chacha20: keystream limit exceeded"));
        }
        self.left -= len;
        let mut data = data;
        if self.partial > 0 {
            let n = data.len().min(64 - self.partial);
            let (head, rest) = data.split_at_mut(n);
            for (d, k) in head.iter_mut().zip(&self.buf[self.partial..]) {
                *d ^= k;
            }
            self.partial += n;
            if self.partial == 64 {
                self.partial = 0;
                self.counter[0] = self.counter[0].wrapping_add(1);
            }
            data = rest;
        }
        let full = data.len() - data.len() % 64;
        let (blocks, tail) = data.split_at_mut(full);
        asm::xor(self.key, &self.counter, blocks);
        self.counter[0] = self.counter[0].wrapping_add((full / 64) as u32);
        if !tail.is_empty() {
            self.buf = [0; 64];
            asm::xor(self.key, &self.counter, &mut self.buf);
            for (d, k) in tail.iter_mut().zip(&self.buf) {
                *d ^= k;
            }
            self.partial = tail.len();
        }
        Ok(())
    }
}

/// Registry constructor: optional `initial_counter` (u32, default 0), as chacha20.
pub fn new(params: &Params) -> Result<Box<dyn StreamCipher>> {
    let initial_counter = params.opt_u32("initial_counter")?.unwrap_or(0);
    Ok(Box::new(Cipher {
        initial_counter,
        #[cfg(not(target_arch = "x86_64"))]
        portable: nextssl_algo_chacha20::new(params)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Error;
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

    fn key(bytes: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(bytes, Len::range(0, usize::MAX)).unwrap()
    }

    fn with_counter(c: u32) -> Box<dyn StreamCipher> {
        new(&Params::new().with("initial_counter", Value::U32(c))).unwrap()
    }

    /// Streaming in pieces of every awkward length gives the bytes of one whole-message pass.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn stream_in_pieces_equals_one_pass() {
        let c = with_counter(7);
        let k = key(&[0x42; 32]);
        let nonce = [9u8; 12];
        let msg: Vec<u8> = (0..3000u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut whole = msg.clone();
        c.apply_keystream(&k, &nonce, &mut whole).unwrap();
        let kd = c.with_key(&k).unwrap();
        for pieces in [
            &[1usize, 63, 64, 65, 16, 16, 16, 16, 200][..],
            &[3000],
            &[64, 64, 128, 7, 1],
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

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn stream_stops_at_the_counter_limit() {
        let c = with_counter(u32::MAX - 2);
        let kd = c.with_key(&key(&[1; 32])).unwrap();
        let mut st = kd.stream(&[0; 12]).unwrap();
        let mut one = [0u8; 64];
        st.update(&mut one).unwrap();
        let mut over = [0u8; 65];
        assert!(st.update(&mut over).is_err());
        assert_eq!(over, [0u8; 65], "nothing processed past the limit");
    }

    #[test]
    fn sizes_match_metadata() {
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.key, Some(Len::fixed(KEY_LEN)));
        assert_eq!(s.nonce, Some(Len::fixed(NONCE_LEN)));
    }

    #[test]
    fn rfc8439_kats() {
        let doc = load("rfc8439.json");
        assert_eq!(doc["algorithm"], "chacha20-ossl");
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let ctr = u32::try_from(v["params"]["initial_counter"].as_u64().unwrap()).unwrap();
            let c = with_counter(ctr);
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let nonce = unhex(v["nonce_hex"].as_str().unwrap());
            let pt = unhex(v["data_hex"].as_str().unwrap());
            let ct = unhex(v["out_hex"].as_str().unwrap());
            let mut buf = pt.clone();
            c.apply_keystream(&k, &nonce, &mut buf).unwrap();
            assert_eq!(buf, ct, "encrypt {id}");
            c.apply_keystream(&k, &nonce, &mut buf).unwrap();
            assert_eq!(buf, pt, "decrypt {id}");
            n += 1;
        }
        assert_eq!(n, 4);
    }

    #[test]
    fn counter_limit_is_enforced_before_touching_data() {
        let k = key(&[9u8; KEY_LEN]);
        let nonce = [3u8; NONCE_LEN];
        // Last usable block counter: exactly one block (<= 64 bytes) is allowed.
        let c = with_counter(u32::MAX - 1);
        let mut one = [0x55u8; 64];
        c.apply_keystream(&k, &nonce, &mut one).unwrap();
        assert_ne!(one, [0x55u8; 64]);
        let mut two = [0x55u8; 65];
        assert!(matches!(
            c.apply_keystream(&k, &nonce, &mut two),
            Err(Error::InvalidInput(_))
        ));
        assert_eq!(two, [0x55u8; 65], "data modified despite error");
        // Counter u32::MAX has no usable block at all; empty input is still fine.
        let c = with_counter(u32::MAX);
        let mut one = [0x55u8; 1];
        assert!(matches!(
            c.apply_keystream(&k, &nonce, &mut one),
            Err(Error::InvalidInput(_))
        ));
        assert_eq!(one, [0x55u8; 1]);
        c.apply_keystream(&k, &nonce, &mut []).unwrap();
        // Counter 0 allows the whole counter space; small inputs always fine.
        with_counter(0)
            .apply_keystream(&k, &nonce, &mut [0u8; 200])
            .unwrap();
    }

    #[test]
    fn counter_param_selects_the_block() {
        // Keystream at counter N+1 equals the second block of the keystream at counter N.
        let k = key(&[1u8; KEY_LEN]);
        let nonce = [2u8; NONCE_LEN];
        let mut a = [0u8; 128];
        with_counter(5).apply_keystream(&k, &nonce, &mut a).unwrap();
        let mut b = [0u8; 64];
        with_counter(6).apply_keystream(&k, &nonce, &mut b).unwrap();
        assert_eq!(a[64..], b);
    }

    #[test]
    fn rejects_bad_lengths_without_touching_data() {
        let c = new(&Params::new()).unwrap();
        for bad in [0usize, 16, 31, 33, 64] {
            let mut d = [0xAAu8; 20];
            let r = c.apply_keystream(&key(&vec![1u8; bad]), &[0u8; NONCE_LEN], &mut d);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "key {bad}");
            assert_eq!(d, [0xAAu8; 20]);
        }
        let k = key(&[1u8; KEY_LEN]);
        for bad in [0usize, 8, 11, 13, 16, 24] {
            let mut d = [0xAAu8; 20];
            let r = c.apply_keystream(&k, &vec![0u8; bad], &mut d);
            assert!(matches!(r, Err(Error::InvalidLength { .. })), "nonce {bad}");
            assert_eq!(d, [0xAAu8; 20]);
        }
    }

    /// Same bytes as the chacha20 crate: lengths around the block and thread split points, counters up to the
    /// last usable block, one-shot and `with_key`.
    #[test]
    fn equals_chacha20_crate() {
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let lens = [
            0usize,
            1,
            63,
            64,
            65,
            127,
            128,
            129,
            255,
            256,
            257,
            511,
            512,
            513,
            1000,
            4096,
            65_537,
            super::PARALLEL_MIN - 1,
            super::PARALLEL_MIN,
            super::PARALLEL_MIN + 63,
            (3 << 20) + 13,
        ];
        for (i, &len) in lens.iter().enumerate() {
            let ctr = match i % 4 {
                0 => 0u32,
                1 => 1,
                2 => (next() as u32) >> 8,
                _ => u32::MAX - 1 - (len as u64).div_ceil(64) as u32,
            };
            let k: Vec<u8> = (0..KEY_LEN).map(|_| next() as u8).collect();
            let nonce: Vec<u8> = (0..NONCE_LEN).map(|_| next() as u8).collect();
            let data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let params = Params::new().with("initial_counter", Value::U32(ctr));
            let mut want = data.clone();
            nextssl_algo_chacha20::new(&params)
                .unwrap()
                .apply_keystream(&key(&k), &nonce, &mut want)
                .unwrap();
            let fast = new(&params).unwrap();
            let mut got = data.clone();
            fast.apply_keystream(&key(&k), &nonce, &mut got).unwrap();
            assert_eq!(got, want, "len {len} ctr {ctr}");
            let mut got = data.clone();
            fast.with_key(&key(&k))
                .unwrap()
                .apply_keystream(&nonce, &mut got)
                .unwrap();
            assert_eq!(got, want, "with_key len {len} ctr {ctr}");
        }
    }
}
