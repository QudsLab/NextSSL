//! Adapter: OpenSSL 3.5.6 SHA-512 (crypto/sha/sha512.c over the x86_64 assembly sha512_block_data_order; symbols
//! renamed `nextssl__sha512_ossl__*`) -> nextssl `Hash`. Same algorithm and encoding as `sha512` (FIPS 180-4), 64-byte
//! output, one-shot and streaming. On targets other than x86_64 the sha512 crate does the work.

use nextssl_core::{Error, Hash, Params, Result, Stream};

const OUT_LEN: usize = 64;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod asm {
    use core::ffi::c_int;

    /// OpenSSL's `SHA512_CTX` (include/openssl/sha.h): the union `u` is 16 u64 words / 128 bytes.
    #[repr(C)]
    pub struct Ctx {
        h: [u64; 8],
        nl: u64,
        nh: u64,
        u: [u64; 16],
        num: u32,
        md_len: u32,
    }

    impl Drop for Ctx {
        fn drop(&mut self) {
            // The buffered block may hold message bytes (for example an HMAC key): wipe the whole state.
            nextssl_core::Zeroize::zeroize(&mut self.h);
            nextssl_core::Zeroize::zeroize(&mut self.u);
            self.nl = 0;
            self.nh = 0;
            self.num = 0;
            self.md_len = 0;
        }
    }

    extern "C" {
        #[link_name = "nextssl__sha512_ossl__OPENSSL_cpuid_setup"]
        fn cpuid_setup();
        #[link_name = "nextssl__sha512_ossl__SHA512_Init"]
        fn init(c: *mut Ctx) -> c_int;
        #[link_name = "nextssl__sha512_ossl__SHA512_Update"]
        fn update(c: *mut Ctx, data: *const u8, len: usize) -> c_int;
        #[link_name = "nextssl__sha512_ossl__SHA512_Final"]
        fn finalize(md: *mut u8, c: *mut Ctx) -> c_int;
    }

    /// A fresh context. Runs OpenSSL's CPU probe once first (the assembly picks its path from it).
    pub fn new() -> Box<Ctx> {
        static ONCE: std::sync::Once = std::sync::Once::new();
        // SAFETY: no arguments; fills OPENSSL_ia32cap_P (renamed, private to this crate) from CPUID. Once makes
        // the single write happen before any reader.
        ONCE.call_once(|| unsafe { cpuid_setup() });
        let mut c = Box::new(Ctx {
            h: [0; 8],
            nl: 0,
            nh: 0,
            u: [0; 16],
            num: 0,
            md_len: 0,
        });
        // SAFETY: c is a writable SHA512_CTX; SHA512_Init only stores the initial state and always returns 1.
        let rc = unsafe { init(&mut *c) };
        assert_eq!(rc, 1);
        c
    }

    pub fn absorb(c: &mut Ctx, data: &[u8]) {
        // SAFETY: c is an initialized SHA512_CTX; data is data.len() readable bytes (any alignment: sha512.c sets
        // SHA512_BLOCK_CAN_MANAGE_UNALIGNED_DATA on x86_64). Always returns 1; keeps no pointer.
        let rc = unsafe { update(c, data.as_ptr(), data.len()) };
        assert_eq!(rc, 1);
    }

    /// Writes the 64-byte digest (md_len of the context).
    pub fn finish(c: &mut Ctx, out: &mut [u8; super::OUT_LEN]) {
        // SAFETY: c is an initialized SHA512_CTX with md_len = 64; out has 64 writable bytes.
        let rc = unsafe { finalize(out.as_mut_ptr(), c) };
        assert_eq!(rc, 1);
    }
}

fn check_out(out: &[u8]) -> Result<()> {
    if out.len() != OUT_LEN {
        return Err(Error::BadOutputLen {
            expected: OUT_LEN,
            got: out.len(),
        });
    }
    Ok(())
}

/// The sha512 crate, made once (targets without the assembly).
#[cfg(not(target_arch = "x86_64"))]
fn portable() -> Result<&'static dyn Hash> {
    static P: std::sync::OnceLock<Box<dyn Hash>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_sha512::new(&Params::new())?);
    }
    P.get().map(|b| &**b).ok_or(Error::Backend("sha512"))
}

struct Impl;

impl Hash for Impl {
    fn output_len(&self) -> usize {
        OUT_LEN
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        check_out(out)?;
        #[cfg(target_arch = "x86_64")]
        {
            let mut c = asm::new();
            asm::absorb(&mut c, data);
            let mut md = [0u8; OUT_LEN];
            asm::finish(&mut c, &mut md);
            out.copy_from_slice(&md);
            Ok(())
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            portable()?.digest(data, out)
        }
    }

    fn start(&self) -> Result<Box<dyn Stream>> {
        #[cfg(target_arch = "x86_64")]
        {
            Ok(Box::new(St(asm::new())))
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            portable()?.start()
        }
    }
}

#[cfg(target_arch = "x86_64")]
struct St(Box<asm::Ctx>);

#[cfg(target_arch = "x86_64")]
impl Stream for St {
    fn update(&mut self, data: &[u8]) -> Result<()> {
        asm::absorb(&mut self.0, data);
        Ok(())
    }

    fn finish(mut self: Box<Self>, out: &mut [u8]) -> Result<()> {
        check_out(out)?;
        let mut md = [0u8; OUT_LEN];
        asm::finish(&mut self.0, &mut md);
        out.copy_from_slice(&md);
        Ok(())
    }
}

/// Registry constructor. sha512-ossl takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(Impl))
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

    #[test]
    fn wrong_output_length_is_refused() {
        let h = new(&Params::new()).unwrap();
        for bad in [OUT_LEN - 1, OUT_LEN + 1, 0] {
            let mut o = vec![0u8; bad];
            assert!(matches!(
                h.digest(b"abc", &mut o),
                Err(Error::BadOutputLen { .. })
            ));
            let mut s = h.start().unwrap();
            s.update(b"abc").unwrap();
            assert!(matches!(s.finish(&mut o), Err(Error::BadOutputLen { .. })));
        }
    }

    #[test]
    fn kat_file() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("kat/sha512.json");
        let doc: J = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["algorithm"], "sha512-ossl");
        let h = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let msg = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut out = [0u8; OUT_LEN];
            h.digest(&msg, &mut out).unwrap();
            assert_eq!(&out[..], &want[..], "{}", v["id"]);
            n += 1;
        }
        assert!(n >= 4, "too few KATs: {n}");
    }

    /// Same digest as the sha512 crate for lengths around the 128-byte block and padding limits, one-shot and
    /// streamed in uneven pieces (including from unaligned addresses).
    #[test]
    fn equals_sha512_crate() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_sha512::new(&Params::new()).unwrap();
        let data: Vec<u8> = (0..70_001u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        for len in [
            0usize, 1, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 1000, 16_384, 65_537,
            70_000,
        ] {
            let mut want = [0u8; OUT_LEN];
            reference.digest(&data[..len], &mut want).unwrap();
            let mut got = [0u8; OUT_LEN];
            fast.digest(&data[..len], &mut got).unwrap();
            assert_eq!(got, want, "one-shot {len}");
            fast.digest(&data[1..len + 1], &mut got).unwrap();
            reference.digest(&data[1..len + 1], &mut want).unwrap();
            assert_eq!(got, want, "unaligned {len}");
            let mut s = fast.start().unwrap();
            let mut pos = 0;
            for (i, step) in [1usize, 7, 128, 3, 200, 61].iter().cycle().enumerate() {
                if pos >= len || i > 10_000 {
                    break;
                }
                let end = (pos + step).min(len);
                s.update(&data[pos..end]).unwrap();
                pos = end;
            }
            let mut st = [0u8; OUT_LEN];
            s.finish(&mut st).unwrap();
            reference.digest(&data[..len], &mut want).unwrap();
            assert_eq!(st, want, "streamed {len}");
        }
    }
}
