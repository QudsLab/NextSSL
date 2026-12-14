//! Adapter: OpenSSL 3.5.6 SHA3-256 (crypto/sha/sha3.c over the x86_64 Keccak-f[1600] assembly
//! keccak1600-x86_64.pl; symbols renamed `nextssl__sha3_256_ossl__*`) -> nextssl `Hash`. Same algorithm and
//! encoding as `sha3-256` (FIPS 202), 32-byte output, one-shot and streaming. On targets other than x86_64
//! the sha3-256 crate does the work.

use nextssl_core::{Error, Hash, Params, Result, Stream};

const OUT_LEN: usize = 32;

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
        #[link_name = "nextssl__sha3_256_ossl__ossl_sha3_init"]
        fn sha3_init(c: *mut Ctx, pad: u8, bitlen: usize) -> c_int;
        #[link_name = "nextssl__sha3_256_ossl__ossl_sha3_update"]
        fn sha3_update(c: *mut Ctx, data: *const u8, len: usize) -> c_int;
        #[link_name = "nextssl__sha3_256_ossl__ossl_sha3_final"]
        fn sha3_final(c: *mut Ctx, out: *mut u8, outlen: usize) -> c_int;
        #[link_name = "nextssl__sha3_256_ossl__ossl_sha3_squeeze"]
        fn sha3_squeeze(c: *mut Ctx, out: *mut u8, outlen: usize) -> c_int;
        #[cfg(test)]
        #[link_name = "nextssl__sha3_256_ossl__nextssl_keccak_ctx_size"]
        fn ctx_size() -> usize;
    }

    #[cfg(test)]
    pub fn c_ctx_size() -> usize {
        // SAFETY: no arguments; returns sizeof(KECCAK1600_CTX).
        unsafe { ctx_size() }
    }

    /// A fresh context: padding byte 0x06 (SHA-3), capacity from bit length 256.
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
        let rc = unsafe { sha3_init(&mut c, 0x06, 256) };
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

fn check_out(out: &[u8]) -> Result<()> {
    if out.len() != OUT_LEN {
        return Err(Error::BadOutputLen {
            expected: OUT_LEN,
            got: out.len(),
        });
    }
    Ok(())
}

/// The sha3-256 crate, made once (targets without the assembly).
#[cfg(not(target_arch = "x86_64"))]
fn portable() -> Result<&'static dyn Hash> {
    static P: std::sync::OnceLock<Box<dyn Hash>> = std::sync::OnceLock::new();
    if P.get().is_none() {
        let _ = P.set(nextssl_algo_sha3_256::new(&Params::new())?);
    }
    P.get().map(|b| &**b).ok_or(Error::Backend("sha3-256"))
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
            asm::finish(&mut c, out);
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
        check_out(out)?;
        asm::finish(&mut self.0, out);
        Ok(())
    }
}

/// Registry constructor. sha3-256-ossl takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_output_length_is_refused() {
        let h = new(&Params::new()).unwrap();
        let n = h.output_len();
        let mut short = vec![0u8; n - 1];
        assert!(matches!(
            h.digest(b"abc", &mut short),
            Err(Error::BadOutputLen { .. })
        ));
        let mut long = vec![0u8; n + 1];
        assert!(matches!(
            h.digest(b"abc", &mut long),
            Err(Error::BadOutputLen { .. })
        ));
    }

    /// The C context size equals the Rust mirror.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctx_layout() {
        assert_eq!(asm::c_ctx_size(), core::mem::size_of::<asm::Ctx>());
    }

    /// Same digest as the sha3-256 crate around the block size and padding limits, one-shot, unaligned and streamed.
    #[test]
    fn equals_sha3_256_crate() {
        let fast = new(&Params::new()).unwrap();
        let reference = nextssl_algo_sha3_256::new(&Params::new()).unwrap();
        let data: Vec<u8> = (0..70_001u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let r = 136;
        for len in [
            0usize,
            1,
            r - 2,
            r - 1,
            r,
            r + 1,
            2 * r - 1,
            2 * r,
            2 * r + 1,
            1000,
            16_384,
            65_537,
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
            let mut pos = 1;
            for step in [1usize, 7, r, 3, 200, 61].iter().cycle() {
                if pos > len {
                    break;
                }
                let end = (pos + step).min(len + 1);
                s.update(&data[pos..end]).unwrap();
                pos = end;
            }
            let mut st = [0u8; OUT_LEN];
            s.finish(&mut st).unwrap();
            assert_eq!(st, want, "streamed {len}");
        }
        for bad in [OUT_LEN - 1, OUT_LEN + 1, 0] {
            let mut o = vec![0u8; bad];
            assert!(fast.digest(b"abc", &mut o).is_err());
            let s = fast.start().unwrap();
            assert!(s.finish(&mut o).is_err());
        }
    }

    #[test]
    fn kat_file() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("kat/sha3-256.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["algorithm"], "sha3-256-ossl");
        let h = new(&Params::new()).unwrap();
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len() / 2)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
                .collect()
        };
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let msg = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut out = [0u8; OUT_LEN];
            h.digest(&msg, &mut out).unwrap();
            assert_eq!(&out[..], &want[..], "{}", v["id"]);
            n += 1;
        }
        assert!(n >= 3, "too few KATs: {n}");
    }
}
