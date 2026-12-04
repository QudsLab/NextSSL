//! Adapter: DSTU 4145-2002 M163_PB_TEST (UAPKI uapkic) (verbatim C from kpqclib, symbols renamed `nextssl__dstu4145_m163_pb_test__*`) -> nextssl `Sign`.
//! Generated wiring, no crypto logic; the C entry points are in shim.c. UNTESTED (not compiled).
//! Randomness comes only from the caller's EntropySource; no deterministic seed (`seed = 0`), no context
//! string (`ctx = 0`: a non-empty ctx is an error). The message is the hash value H (32, 48 or 64 bytes); nothing is hashed here.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

const PK: usize = 42;
const SK: usize = 21;
const SIG_MIN: usize = 42;
const SIG_MAX: usize = 42;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__dstu4145_m163_pb_test__ns_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__dstu4145_m163_pb_test__ns_sign"]
        pub fn sign(
            sig: *mut u8,
            siglen: *mut usize,
            m: *const u8,
            mlen: usize,
            sk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__dstu4145_m163_pb_test__ns_verify"]
        pub fn verify(
            sig: *const u8,
            siglen: usize,
            m: *const u8,
            mlen: usize,
            pk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__dstu4145_m163_pb_test__ns_pk_bytes"]
        pub fn pk_bytes() -> usize;
        #[link_name = "nextssl__dstu4145_m163_pb_test__ns_sk_bytes"]
        pub fn sk_bytes() -> usize;
        #[link_name = "nextssl__dstu4145_m163_pb_test__ns_sig_bytes_max"]
        pub fn sig_bytes_max() -> usize;
        #[link_name = "nextssl__dstu4145_m163_pb_test__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__dstu4145_m163_pb_test__rng_failed"]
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

/// The C side reports its own sizes; a mismatch with the constants above is an error, never a guess.
#[allow(unsafe_code)]
fn sizes_match() -> bool {
    // SAFETY: the three functions take no arguments and return constants.
    unsafe { ffi::pk_bytes() == PK && ffi::sk_bytes() == SK && ffi::sig_bytes_max() == SIG_MAX }
}

impl Sign for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            sig: Some(Len::range(SIG_MIN, SIG_MAX)),
            seed: Some(Len::fixed(0)),
            block: Some(Len::range(32, 64)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        if !sizes_match() {
            return Err(Error::Backend("C size constants differ from the glue"));
        }
        let mut pk = vec![0u8; PK];
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        // SAFETY: pk/sk are valid for PK/SK bytes, the exact sizes the C side writes.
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
        if !matches!(msg.len(), 32 | 48 | 64) {
            return Err(len_err("msg", msg.len(), 32, 64));
        }
        if sk.len() != SK {
            return Err(len_err("sk", sk.len(), SK, SK));
        }
        let mut sig = vec![0u8; SIG_MAX];
        let mut siglen: usize = 0;
        // SAFETY: sig has SIG_MAX bytes (the C side never writes more); msg/sk valid for their lengths.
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
        if !matches!(msg.len(), 32 | 48 | 64) {
            return Err(len_err("msg", msg.len(), 32, 64));
        }
        if pk.len() != PK {
            return Err(len_err("pk", pk.len(), PK, PK));
        }
        if sig.len() < SIG_MIN || sig.len() > SIG_MAX {
            return Err(len_err("sig", sig.len(), SIG_MIN, SIG_MAX));
        }
        // SAFETY: sig/msg/pk valid for the lengths passed; the C side validates the signature layout itself.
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
        Ok(rc == 1)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic unbounded byte stream (splitmix64).
    struct Stream(u64);
    impl EntropySource for Stream {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let x = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                let x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                *b = (x ^ (x >> 31)) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn roundtrip_and_rejects() {
        let g = new(&Params::new()).unwrap();
        let mut rng = Stream(7);
        let (pk, sk) = g.keygen(&mut rng).unwrap();
        let msg = [0x5au8; 32];
        let sig = g.sign(&sk, &msg, b"", &mut rng).unwrap();
        assert!(g.verify(&pk, &msg, b"", &sig).unwrap());
        let mut bad = msg;
        bad[0] ^= 1;
        assert!(!g.verify(&pk, &bad, b"", &sig).unwrap());
        assert!(g.sign(&sk, &msg, b"ctx", &mut rng).is_err());
        let too_long = Signature::from_vec(vec![0; SIG_MAX + 1], Len::fixed(SIG_MAX + 1)).unwrap();
        assert!(matches!(
            g.verify(&pk, &msg, b"", &too_long),
            Err(Error::InvalidLength { .. })
        ));
    }
}
