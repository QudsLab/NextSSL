//! Adapter: WOTS+ one-time signature, verbatim C upstream (symbols renamed `nextssl__wots_plus__*`) -> nextssl `Sign`.
//! Generated wiring, no crypto logic. The one-time part of XMSS (WOTSP-SHAKE_256: n = 32, w = 16) as a scheme of its own: SHAKE256 of a deterministic value R, the public key and the message is signed, the public key is the hash of the 67 chain ends. A key must sign one message only.
//! Randomness comes only from the caller's EntropySource; there is no deterministic seed (`seed = 0`) and no context
//! string (a non-empty ctx is an error, never ignored).

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

const PK: usize = 64;
const SK: usize = 128;
const SIG_MAX: usize = 2176;
const SIG_MIN: usize = 2176;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__wots_plus__shim_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__wots_plus__shim_sign"]
        pub fn sign(
            sig: *mut u8,
            siglen: *mut usize,
            m: *const u8,
            mlen: usize,
            sk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__wots_plus__shim_verify"]
        pub fn verify(
            sig: *const u8,
            siglen: usize,
            m: *const u8,
            mlen: usize,
            pk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__wots_plus__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__wots_plus__rng_failed"]
        pub fn rng_failed() -> c_int;
    }

    /// Trampoline called by the C `randombytes`; fills `out[..n]` from the active EntropySource.
    ///
    /// # Safety
    /// `ctx` must be the `*mut &mut dyn EntropySource` installed by `with_rng` and `out` must be
    /// valid for `n` writable bytes.
    pub unsafe extern "C" fn fill_cb(ctx: *mut c_void, out: *mut u8, n: usize) -> c_int {
        // SAFETY: ctx is the live `&mut &mut dyn EntropySource` set by `with_rng` on this thread
        // for the duration of the C call; `out` is valid for `n` bytes per the shim's contract.
        let rng = unsafe { &mut *(ctx as *mut &mut dyn nextssl_core::EntropySource) };
        let buf = unsafe { core::slice::from_raw_parts_mut(out, n) };
        match rng.fill(buf) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    }
}

/// Runs `f` (a C call) with `rng` installed as the source of the upstream's `randombytes`.
/// A failed or exhausted entropy source is an error, never a zero fill.
#[allow(unsafe_code)]
fn with_rng<T>(rng: &mut dyn EntropySource, f: impl FnOnce() -> T) -> Result<T> {
    struct Scope;
    impl Drop for Scope {
        fn drop(&mut self) {
            // SAFETY: clears the thread-local callback installed below.
            unsafe { ffi::rng_set(None, core::ptr::null_mut()) }
        }
    }
    let mut r: &mut dyn EntropySource = rng;
    let ctx = (&mut r as *mut &mut dyn EntropySource).cast::<core::ffi::c_void>();
    // SAFETY: `ctx` outlives the scope; the callback matches FillFn.
    unsafe { ffi::rng_set(Some(ffi::fill_cb), ctx) };
    let _scope = Scope;
    let v = f();
    // SAFETY: reads the thread-local failure flag set by the shim.
    if unsafe { ffi::rng_failed() } != 0 {
        return Err(Error::EntropyFailure("entropy source failed during C call"));
    }
    Ok(v)
}

fn len_err(what: &'static str, got: usize, min: usize, max: usize) -> Error {
    Error::InvalidLength {
        what,
        got,
        min,
        max,
    }
}

struct S;

impl Sign for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            sig: Some(Len::range(SIG_MIN, SIG_MAX)),
            seed: Some(Len::fixed(0)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let mut pk = vec![0u8; PK];
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        // SAFETY: pk/sk are valid for PK/SK bytes, the exact sizes of the upstream API.
        #[allow(unsafe_code)]
        let rc = with_rng(rng, || unsafe {
            ffi::keypair(pk.as_mut_ptr(), sk.as_mut_ptr())
        })?;
        if rc != 0 {
            return Err(Error::Backend("keypair failed"));
        }
        Ok((
            PublicKey::from_vec(pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        if !ctx.is_empty() {
            return Err(Error::InvalidInput("this algorithm has no context string"));
        }
        if sk.len() != SK {
            return Err(len_err("sk", sk.len(), SK, SK));
        }
        let mut sig = vec![0u8; SIG_MAX];
        let mut siglen = 0usize;
        // SAFETY: sig has room for SIG_MAX bytes, the bound of the upstream; msg/sk valid for their lengths.
        #[allow(unsafe_code)]
        let rc = with_rng(rng, || unsafe {
            ffi::sign(
                sig.as_mut_ptr(),
                &mut siglen,
                msg.as_ptr(),
                msg.len(),
                sk.as_bytes().as_ptr(),
            )
        })?;
        if rc != 0 || !(SIG_MIN..=SIG_MAX).contains(&siglen) {
            return Err(Error::Backend("signing failed"));
        }
        sig.truncate(siglen);
        Signature::from_vec(sig, Len::range(SIG_MIN, SIG_MAX))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        if !ctx.is_empty() {
            return Err(Error::InvalidInput("this algorithm has no context string"));
        }
        if pk.len() != PK {
            return Err(len_err("pk", pk.len(), PK, PK));
        }
        if sig.len() < SIG_MIN || sig.len() > SIG_MAX {
            return Err(len_err("sig", sig.len(), SIG_MIN, SIG_MAX));
        }
        // SAFETY: every pointer is valid for the length passed with it, pk for PK bytes; the C code only reads.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::verify(
                sig.as_bytes().as_ptr(),
                sig.len(),
                msg.as_ptr(),
                msg.len(),
                pk.as_bytes().as_ptr(),
            )
        };
        Ok(rc == 0)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic stream of any length (test only).
    struct Stream(u64);
    impl EntropySource for Stream {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for o in out {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *o = (self.0 >> 56) as u8;
            }
            Ok(())
        }
    }

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn check() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for (i, v) in (0..).zip(j["vectors"].as_array().unwrap()) {
            let mut rng = Stream(1000 + i);
            let mut msg = unhex(&v["msg_hex"]);
            let (pk, sk) = S.keygen(&mut rng).unwrap();
            assert_eq!(pk.as_bytes(), unhex(&v["pk_hex"]));
            assert_eq!(sk.as_bytes(), unhex(&v["sk_hex"]));
            let sig = S.sign(&sk, &msg, b"", &mut rng).unwrap();
            assert_eq!(sig.as_bytes(), unhex(&v["sig_hex"]));
            assert!(S.verify(&pk, &msg, b"", &sig).unwrap());
            msg[0] ^= 1;
            assert!(!S.verify(&pk, &msg, b"", &sig).unwrap());
            assert!(S.sign(&sk, &msg, b"x", &mut rng).is_err());
        }
    }

    #[test]
    fn kat_json() {
        if cfg!(target_family = "wasm") {
            return check(); // no threads there; the wasm runner sets the stack size
        }
        // the upstream keeps large arrays on the stack
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(check)
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn entropy_failure_is_an_error() {
        let mut dry = nextssl_core::testing::FixedEntropy::new(&[0u8; 1]);
        assert!(S.keygen(&mut dry).is_err());
    }
}
