//! Adapter: Blockchain Commons bc-shamir (verbatim C, symbols renamed `nextssl__bc_shamir__*`; SLIP-0039-style Shamir over
//! GF(256) with a 4-byte HMAC-SHA-256 digest share) -> nextssl `Threshold`. The C code's HMAC-SHA-256 is RustCrypto `hmac` and
//! `sha2` through `nextssl__bc_shamir__hmac_cb` below; its random bytes come only from the caller's EntropySource, through
//! the upstream's RNG callback (a failing source aborts the split and no share is released; zeros are never used).
//! A share is `t (1 byte) || x (1 byte) || y (secret length bytes)`, x = 0..n-1 as the C code numbers them; the C API wants the
//! threshold at recovery, so the adapter stores it. Secret 16..=32 bytes and even, 1 <= t <= n <= 16 (upstream limits). `combine` needs
//! at least `t` shares of one set (equal `t` and length, distinct x); the first `t` rebuild the secret and every further share is
//! checked against it, so an extra wrong share is an error, not silently ignored. The scheme's digest share makes a wrong set an error.

use core::ffi::c_void;
use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};

const MAX_N: usize = 16;
const SECRET_MIN: usize = 16;
const SECRET_MAX: usize = 32;
const SHARE: Len = Len::range(2 + SECRET_MIN, 2 + SECRET_MAX);

type RngFn = unsafe extern "C" fn(*mut u8, usize, *mut c_void);

mod ffi {
    #![allow(unsafe_code)]
    use super::RngFn;
    use core::ffi::c_void;
    extern "C" {
        #[link_name = "nextssl__bc_shamir__split_secret"]
        pub fn split_secret(
            threshold: u8,
            share_count: u8,
            secret: *const u8,
            secret_length: u32,
            result: *mut u8,
            ctx: *mut c_void,
            random_generator: Option<RngFn>,
        ) -> i32;
        #[link_name = "nextssl__bc_shamir__recover_secret"]
        pub fn recover_secret(
            threshold: u8,
            x: *const u8,
            shares: *const *const u8,
            share_length: u32,
            secret: *mut u8,
        ) -> i32;
    }
}

/// hmac_sha256() of bc-crypto-base for the verbatim C (compat/bc_crypto_cb.c): HMAC-SHA-256 of `msg[..msg_len]` under
/// `key[..key_len]` into `digest32[..32]`.
///
/// # Safety
/// `key` and `msg` must be valid for reads of `key_len` / `msg_len` bytes (either length may be 0) and `digest32` valid for
/// writes of 32 bytes. It is called only from compat/bc_crypto_cb.c, by bc-shamir's `create_digest`, with its own buffers; no
/// pointer is kept.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn nextssl__bc_shamir__hmac_cb(
    key: *const u8,
    key_len: usize,
    msg: *const u8,
    msg_len: usize,
    digest32: *mut u8,
) {
    use hmac::{Hmac, Mac};
    // SAFETY: the caller contract above (valid `key`/`msg` for their lengths, `digest32` for 32 bytes).
    let (k, m, out) = unsafe {
        (
            if key_len == 0 {
                &[][..]
            } else {
                core::slice::from_raw_parts(key, key_len)
            },
            if msg_len == 0 {
                &[][..]
            } else {
                core::slice::from_raw_parts(msg, msg_len)
            },
            core::slice::from_raw_parts_mut(digest32, 32),
        )
    };
    // HMAC accepts a key of any length, so new_from_slice cannot fail; on the impossible error the output is left zero and
    // bc-shamir's digest check then fails closed.
    if let Ok(mut mac) = <Hmac<sha2::Sha256> as Mac>::new_from_slice(k) {
        mac.update(m);
        out.copy_from_slice(&mac.finalize().into_bytes());
    } else {
        out.fill(0);
    }
}

struct RngCtx<'a> {
    src: &'a mut dyn EntropySource,
    failed: bool,
}

/// Random-byte callback for `split_secret`.
///
/// # Safety
/// `ctx` must be the `*mut RngCtx` installed by `split` and `out` valid for `n` writable bytes; the C code calls it only
/// during `split_secret`, on the calling thread.
#[allow(unsafe_code)]
unsafe extern "C" fn fill_cb(out: *mut u8, n: usize, ctx: *mut c_void) {
    // SAFETY: ctx is the live `RngCtx` of `split` for the duration of the C call; `out` is valid for `n` bytes per the contract.
    let (c, buf) = unsafe {
        (
            &mut *(ctx as *mut RngCtx),
            core::slice::from_raw_parts_mut(out, n),
        )
    };
    if c.failed || c.src.fill(buf).is_err() {
        c.failed = true;
        buf.fill(0);
    }
}

fn c_err(rc: i32) -> Error {
    match rc {
        -101 => Error::InvalidInput("bc-shamir: secret too long"),
        -102 => Error::InvalidInput("bc-shamir: too many shares"),
        -103 => Error::InvalidInput("bc-shamir: interpolation failed"),
        -104 => Error::InvalidInput("bc-shamir: digest mismatch (a share is wrong or corrupted)"),
        -105 => Error::InvalidInput("bc-shamir: secret too short"),
        -106 => Error::InvalidInput("bc-shamir: secret length must be even"),
        -107 => Error::InvalidInput("bc-shamir: invalid threshold"),
        _ => Error::Backend("bc-shamir: unexpected return code"),
    }
}

struct Alg;

/// Calls `recover_secret` for the `t` shares `sel` (indices into `shares`, already validated).
#[allow(unsafe_code)]
fn recover(t: usize, ylen: usize, shares: &[&[u8]], sel: &[usize]) -> Result<Zeroizing<Vec<u8>>> {
    let xs: Vec<u8> = sel.iter().map(|&i| shares[i][1]).collect();
    let ys: Vec<*const u8> = sel.iter().map(|&i| shares[i][2..].as_ptr()).collect();
    let mut secret = Zeroizing::new(vec![0u8; ylen]);
    // SAFETY: xs has t entries, ys has t pointers each to ylen readable bytes (share lengths checked by the caller), secret has
    // ylen writable bytes; ylen is 16..=32 and t is 1..=16, the C code's limits.
    let rc = unsafe {
        ffi::recover_secret(
            t as u8,
            xs.as_ptr(),
            ys.as_ptr(),
            ylen as u32,
            secret.as_mut_ptr(),
        )
    };
    if rc < 0 {
        return Err(c_err(rc));
    }
    if rc as usize != ylen {
        return Err(Error::Backend("bc-shamir: unexpected secret length"));
    }
    Ok(secret)
}

impl Threshold for Alg {
    fn max_parties(&self) -> usize {
        MAX_N
    }

    #[allow(unsafe_code)]
    fn split(
        &self,
        secret: &[u8],
        t: usize,
        n: usize,
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<Share>> {
        nextssl_core::check_threshold(t, n, MAX_N)?;
        nextssl_core::check_len("secret", secret.len(), SECRET_MIN, SECRET_MAX)?;
        if secret.len() % 2 != 0 {
            return Err(Error::InvalidInput("bc-shamir: secret length must be even"));
        }
        let mut ctx = RngCtx {
            src: rng,
            failed: false,
        };
        let mut out = Zeroizing::new(vec![0u8; n * secret.len()]);
        // SAFETY: secret is valid for secret.len() bytes (16..=32), out for n * secret.len() bytes, ctx outlives the call and
        // fill_cb matches the upstream's callback type; t and n are 1..=16 (checked above).
        let rc = unsafe {
            ffi::split_secret(
                t as u8,
                n as u8,
                secret.as_ptr(),
                secret.len() as u32,
                out.as_mut_ptr(),
                (&mut ctx as *mut RngCtx).cast::<c_void>(),
                Some(fill_cb),
            )
        };
        if ctx.failed {
            return Err(Error::EntropyFailure("entropy source failed during split"));
        }
        if rc < 0 {
            return Err(c_err(rc));
        }
        if rc as usize != n {
            return Err(Error::Backend("bc-shamir: wrong number of shares produced"));
        }
        (0..n)
            .map(|i| {
                let mut v = Zeroizing::new(Vec::with_capacity(2 + secret.len()));
                v.push(t as u8);
                v.push(i as u8);
                v.extend_from_slice(&out[i * secret.len()..(i + 1) * secret.len()]);
                Share::from_bytes(&v, SHARE)
            })
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        let first = shares.first().ok_or(Error::InvalidInput("no shares"))?;
        let t = first.as_bytes()[0] as usize;
        let len = first.len();
        if !(1..=MAX_N).contains(&t) {
            return Err(Error::InvalidInput("share records an invalid threshold"));
        }
        let mut raw: Vec<&[u8]> = Vec::with_capacity(shares.len());
        for s in shares {
            SHARE.check("share", s.len())?;
            let b = s.as_bytes();
            if s.len() != len || b[0] as usize != t {
                return Err(Error::InvalidInput("shares differ in threshold or length"));
            }
            if b[1] as usize >= MAX_N {
                return Err(Error::InvalidInput("share index above 15"));
            }
            if raw.iter().any(|o| o[1] == b[1]) {
                return Err(Error::InvalidInput("duplicate share index"));
            }
            raw.push(b);
        }
        if (len - 2) % 2 != 0 {
            return Err(Error::InvalidInput("bc-shamir: secret length must be even"));
        }
        if raw.len() < t {
            return Err(Error::InvalidInput(
                "not enough shares for the recorded threshold",
            ));
        }
        let ylen = len - 2;
        let idx: Vec<usize> = (0..t).collect();
        let secret = recover(t, ylen, &raw, &idx)?;
        // every further share must agree: rebuild with it replacing the last of the first t
        for extra in t..raw.len() {
            let mut sel = idx.clone();
            sel[t - 1] = extra;
            let again = recover(t, ylen, &raw, &sel)?;
            if !nextssl_core::ct_eq(&again, &secret) {
                return Err(Error::InvalidInput("shares are inconsistent"));
            }
        }
        Ok(secret)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Threshold>> {
    Ok(Box::new(Alg))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entropy that returns a fixed stream, then fails (a split must not need more than the reference drew).
    struct Fixed(Vec<u8>, usize);
    impl EntropySource for Fixed {
        fn fill(&mut self, dst: &mut [u8]) -> Result<()> {
            if self.1 + dst.len() > self.0.len() {
                return Err(Error::EntropyFailure("test stream exhausted"));
            }
            dst.copy_from_slice(&self.0[self.1..self.1 + dst.len()]);
            self.1 += dst.len();
            Ok(())
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// Replays kat/kat.json: split with the recorded random stream gives the reference shares byte for byte (and uses all of
    /// the stream), and every recorded subset recovers the secret.
    #[test]
    fn reference_vectors() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let mut n_vec = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let secret = unhex(v["secret_hex"].as_str().unwrap());
            let (t, n) = (
                v["t"].as_u64().unwrap() as usize,
                v["n"].as_u64().unwrap() as usize,
            );
            let mut rng = Fixed(unhex(v["rng_hex"].as_str().unwrap()), 0);
            let shares = Alg.split(&secret, t, n, &mut rng).unwrap();
            assert_eq!(rng.1, rng.0.len(), "{id}: random bytes drawn");
            let want: Vec<Vec<u8>> = v["shares_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| unhex(h.as_str().unwrap()))
                .collect();
            assert_eq!(shares.len(), want.len(), "{id}");
            for (g, w) in shares.iter().zip(&want) {
                assert_eq!(g.as_bytes(), &w[..], "{id}: share");
            }
            for set in v["recover_sets"].as_array().unwrap() {
                let pick: Vec<Share> = set
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| Share::from_bytes(&want[i.as_u64().unwrap() as usize], SHARE).unwrap())
                    .collect();
                assert_eq!(
                    &Alg.combine(&pick).unwrap()[..],
                    &secret[..],
                    "{id}: combine"
                );
            }
            n_vec += 1;
        }
        assert_eq!(n_vec, 15);
    }

    #[test]
    fn refusals() {
        let secret = [7u8; 32];
        let mut rng = Fixed(vec![0x42; 4096], 0);
        let shares = Alg.split(&secret, 3, 5, &mut rng).unwrap();
        let pick = |ids: &[usize]| -> Vec<Share> {
            ids.iter()
                .map(|&i| Share::from_bytes(shares[i].as_bytes(), SHARE).unwrap())
                .collect()
        };
        assert!(Alg.combine(&pick(&[0, 1])).is_err());
        assert!(Alg.combine(&pick(&[0, 0, 1])).is_err());
        assert_eq!(&Alg.combine(&pick(&[4, 2, 0, 1])).unwrap()[..], &secret[..]);
        let mut bad = shares[1].as_bytes().to_vec();
        bad[5] ^= 1;
        let mut set = pick(&[0, 2]);
        set.push(Share::from_bytes(&bad, SHARE).unwrap());
        assert!(Alg.combine(&set).is_err());
        assert!(Alg
            .split(&secret[..15], 2, 3, &mut Fixed(vec![0; 64], 0))
            .is_err());
        assert!(Alg
            .split(&secret, 2, 17, &mut Fixed(vec![0; 64], 0))
            .is_err());
        assert!(Alg.split(&secret, 2, 3, &mut Fixed(vec![0; 3], 0)).is_err());
    }
}
