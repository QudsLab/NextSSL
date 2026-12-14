//! Adapter: OpenSSL 3.5.6 SHAKE256 (crypto/sha/sha3.c over the x86_64 Keccak-f[1600] assembly
//! keccak1600-x86_64.pl; symbols renamed `nextssl__shake256_ossl__*`) -> nextssl `Xof`. Same algorithm and
//! encoding as `shake256` (FIPS 202): fills the whole of `out` (non-empty), no parameters. On targets other
//! than x86_64 the shake256 crate does the work.

use nextssl_core::{Len, Params, Result, Stream, Xof};

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod asm {
    use core::ffi::c_int;

    /// OpenSSL's `KECCAK1600_CTX` (include/internal/sha3.h); `meth` is three function pointers sha3.c never
    /// reads. A test checks the size against the C definition.
    #[repr(C)]
    pub struct Ctx {
        a: [u64; 25],
        buf: [u8; 168],
        block_size: usize,
        md_size: usize,
        bufsz: usize,
        pad: u8,
        meth: [usize; 3],
        xof_state: c_int,
    }

    impl Drop for Ctx {
        fn drop(&mut self) {
            // The state and the buffered block depend on the message (for example an HMAC key): wipe them.
            nextssl_core::Zeroize::zeroize(&mut self.a);
            nextssl_core::Zeroize::zeroize(&mut self.buf);
            self.bufsz = 0;
        }
    }

    extern "C" {
        #[link_name = "nextssl__shake256_ossl__ossl_sha3_init"]
        fn sha3_init(c: *mut Ctx, pad: u8, bitlen: usize) -> c_int;
        #[link_name = "nextssl__shake256_ossl__ossl_sha3_update"]
        fn sha3_update(c: *mut Ctx, data: *const u8, len: usize) -> c_int;
        #[link_name = "nextssl__shake256_ossl__ossl_sha3_final"]
        fn sha3_final(c: *mut Ctx, out: *mut u8, outlen: usize) -> c_int;
        #[link_name = "nextssl__shake256_ossl__ossl_sha3_squeeze"]
        fn sha3_squeeze(c: *mut Ctx, out: *mut u8, outlen: usize) -> c_int;
        #[cfg(test)]
        #[link_name = "nextssl__shake256_ossl__nextssl_keccak_ctx_size"]
        fn ctx_size() -> usize;
    }

    #[cfg(test)]
    pub fn c_ctx_size() -> usize {
        // SAFETY: no arguments; returns sizeof(KECCAK1600_CTX).
        unsafe { ctx_size() }
    }

    /// A fresh context: padding byte 0x1f (SHAKE), capacity from bit length 256.
    pub fn new() -> Ctx {
        let mut c = Ctx {
            a: [0; 25],
            buf: [0; 168],
            block_size: 0,
            md_size: 0,
            bufsz: 0,
            pad: 0,
            meth: [0; 3],
            xof_state: 0,
        };
        // SAFETY: c is a writable KECCAK1600_CTX; ossl_sha3_init only stores the initial state and returns 1 for
        // any block size that fits the buffer (all SHA-3 / SHAKE sizes).
        let rc = unsafe { sha3_init(&mut c, 0x1f, 256) };
        assert_eq!(rc, 1);
        c
    }

    pub fn absorb(c: &mut Ctx, data: &[u8]) {
        // SAFETY: c is an initialized context; data is data.len() readable bytes (any alignment: the assembly
        // reads lanes with unaligned loads). Returns 1 before finalization, which the callers guarantee.
        let rc = unsafe { sha3_update(c, data.as_ptr(), data.len()) };
        assert_eq!(rc, 1);
    }

    /// Pads and writes `out.len()` (> 0) bytes: the digest of a hash, or the first output of an XOF.
    #[allow(dead_code)]
    pub fn finish(c: &mut Ctx, out: &mut [u8]) {
        debug_assert!(!out.is_empty());
        // SAFETY: c is an initialized context that was not finalized (the callers consume it); out is out.len()
        // writable bytes.
        let rc = unsafe { sha3_final(c, out.as_mut_ptr(), out.len()) };
        assert_eq!(rc, 1);
    }

    /// XOF output of any length (one call, as OpenSSL's provider squeezes).
    #[allow(dead_code)]
    pub fn squeeze(c: &mut Ctx, out: &mut [u8]) {
        // SAFETY: c is an initialized context not finalized by sha3_final; out is out.len() writable bytes.
        let rc = unsafe { sha3_squeeze(c, out.as_mut_ptr(), out.len()) };
        assert_eq!(rc, 1);
    }
}

/// The shake256 crate, made once (targets without the assembly).
#[cfg(not(target_arch = "x86_64"))]
fn portable() -> Result<&'static dyn Xof> {
    static P: std::sync::OnceLock<Box<dyn Xof>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_shake256::new(&Params::new())?);
    }
    P.get()
        .map(|b| &**b)
        .ok_or(nextssl_core::Error::Backend("shake256"))
}

struct Impl;

impl Xof for Impl {
    fn squeeze(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, usize::MAX).check("out", out.len())?;
        #[cfg(target_arch = "x86_64")]
        {
            let mut c = asm::new();
            asm::absorb(&mut c, data);
            asm::squeeze(&mut c, out);
            Ok(())
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            portable()?.squeeze(data, out)
        }
    }

    fn start(&self) -> Result<Box<dyn Stream>> {
        #[cfg(target_arch = "x86_64")]
        {
            Ok(Box::new(St(Box::new(asm::new()))))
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
        Len::range(1, usize::MAX).check("out", out.len())?;
        asm::squeeze(&mut self.0, out);
        Ok(())
    }
}

/// Registry constructor. shake256-ossl takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Xof>> {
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

    #[test]
    fn cavp_kats() {
        let x = new(&Params::new()).unwrap();
        let doc = load("cavp-shake256.json");
        assert_eq!(doc["algorithm"], "shake256-ossl");
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let msg = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut got = vec![0u8; want.len()];
            x.squeeze(&msg, &mut got).unwrap();
            assert_eq!(got, want, "{id}");
            // Prefix property: a shorter request is a prefix of a longer one.
            if want.len() > 1 {
                let mut shorter = vec![0u8; want.len() - 1];
                x.squeeze(&msg, &mut shorter).unwrap();
                assert_eq!(shorter, want[..want.len() - 1], "{id} prefix");
            }
            n += 1;
        }
        assert_eq!(n, 309);
    }

    #[test]
    fn empty_output_is_refused_and_long_output_works() {
        let x = new(&Params::new()).unwrap();
        assert!(matches!(
            x.squeeze(b"abc", &mut []),
            Err(Error::InvalidLength { .. })
        ));
        let mut long = vec![0u8; 100_000];
        x.squeeze(b"abc", &mut long).unwrap();
        let mut head = [0u8; 64];
        x.squeeze(b"abc", &mut head).unwrap();
        assert_eq!(long[..64], head);
    }

    /// The C context size equals the Rust mirror.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctx_layout() {
        assert_eq!(asm::c_ctx_size(), core::mem::size_of::<asm::Ctx>());
    }

    /// Same output as the shake256 crate for input and output lengths around the rate, one-shot and streamed.
    #[test]
    fn equals_shake256_crate() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_shake256::new(&Params::new()).unwrap();
        let data: Vec<u8> = (0..70_001u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let r = 136;
        for len in [0usize, 1, r - 1, r, r + 1, 2 * r + 5, 16_384, 70_000] {
            for olen in [1usize, 16, 32, r - 1, r, r + 1, 3 * r + 7, 10_000] {
                let mut want = vec![0u8; olen];
                reference.squeeze(&data[..len], &mut want).unwrap();
                let mut got = vec![0u8; olen];
                fast.squeeze(&data[..len], &mut got).unwrap();
                assert_eq!(got, want, "one-shot {len}/{olen}");
                let mut s = fast.start().unwrap();
                for c in data[1..len + 1].chunks(r + 3) {
                    s.update(c).unwrap();
                }
                let mut st = vec![0u8; olen];
                s.finish(&mut st).unwrap();
                reference.squeeze(&data[1..len + 1], &mut want).unwrap();
                assert_eq!(st, want, "streamed unaligned {len}/{olen}");
            }
        }
        assert!(fast.squeeze(b"abc", &mut []).is_err());
        assert!(fast.start().unwrap().finish(&mut []).is_err());
    }
}
