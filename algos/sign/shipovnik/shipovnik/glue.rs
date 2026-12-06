//! Adapter: PQClean `shipovnik (SUPERCOP crypto_sign) (ref)` (verbatim C, symbols renamed `nextssl__shipovnik__*`) -> nextssl `Sign`.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Randomness comes only from the
//! caller's EntropySource; there is no deterministic seed (`seed = 0`) and no context string
//! (`ctx = 0`: a non-empty ctx is an error, never ignored).

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

const PK: usize = 181;
const SK: usize = 362;
/// Largest signature (every round opened with sigma||u, DELTA = 219): CS_BYTES + DELTA * (SIGMA_PACKED + N/8).
const SIG_MAX: usize = 1_072_662;
/// Smallest signature (every challenge 2: CS_BYTES + DELTA * 2 * N/8). Signatures are variable length.
const SIG_MIN: usize = 200_604;
/// Upstream verify() takes no length and reads up to SIG_MAX bytes from `sig`.
const CS_BYTES: usize = 42_048;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__shipovnik__shipovnik_generate_keys"]
        pub fn keypair(sk: *mut u8, pk: *mut u8);
        #[link_name = "nextssl__shipovnik__shipovnik_sign"]
        pub fn sign(
            sk: *const u8,
            msg: *const u8,
            msg_len: usize,
            sig: *mut u8,
            sig_len: *mut usize,
        );
        #[link_name = "nextssl__shipovnik__shipovnik_verify"]
        pub fn verify(pk: *const u8, sig: *const u8, msg: *const u8, msg_len: usize) -> c_int;
        #[link_name = "nextssl__shipovnik__ns_shipovnik_sig_len"]
        pub fn sig_len(msg: *const u8, msg_len: usize, cs: *const u8) -> usize;
        #[link_name = "nextssl__shipovnik__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__shipovnik__rng_failed"]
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
        // upstream builds sk with `sk[j] <<= 1`, so it must start zeroed
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        // SAFETY: pk/sk are valid for PK/SK bytes, the exact sizes of the upstream API.
        #[allow(unsafe_code)]
        with_rng(rng, || unsafe {
            ffi::keypair(sk.as_mut_ptr(), pk.as_mut_ptr())
        })?;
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
        // upstream leaves sig_len untouched on its internal error paths: 0 means failure
        let mut sig_len: usize = 0;
        // SAFETY: sig has SIG_MAX bytes (SHIPOVNIK_SIGBYTES); msg/sk valid for their lengths.
        #[allow(unsafe_code)]
        with_rng(rng, || unsafe {
            ffi::sign(
                sk.as_bytes().as_ptr(),
                msg.as_ptr(),
                msg.len(),
                sig.as_mut_ptr(),
                &mut sig_len,
            )
        })?;
        if !(SIG_MIN..=SIG_MAX).contains(&sig_len) {
            return Err(Error::Backend(
                "signing failed: unexpected signature length",
            ));
        }
        sig.truncate(sig_len);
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
        // The exact length follows from the signature's own commitments and the message (shim.c, upstream
        // routines): any other length (short or trailing bytes) is rejected, so verify() never over-reads.
        // SAFETY: sig has at least SIG_MIN > CS_BYTES bytes (checked above); msg valid for msg.len().
        #[allow(unsafe_code)]
        let exact = unsafe { ffi::sig_len(msg.as_ptr(), msg.len(), sig.as_bytes().as_ptr()) };
        if exact == 0 {
            return Ok(false);
        }
        // The length is in the declared range but does not match what this message implies: the signature
        // is invalid for this message (a wrong message changes the challenge), never an error.
        if exact != sig.len() {
            return Ok(false);
        }
        let mut buf = vec![0u8; SIG_MAX];
        buf[..sig.len()].copy_from_slice(sig.as_bytes());
        const { assert!(CS_BYTES < SIG_MIN) };
        // SAFETY: buf is valid for SIG_MAX bytes, pk checked above, msg valid for msg.len().
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::verify(
                pk.as_bytes().as_ptr(),
                buf.as_ptr(),
                msg.as_ptr(),
                msg.len(),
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

    /// Deterministic unbounded byte stream (splitmix64); signing consumes about 2.6 MB.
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
        let mut rng = Stream(1);
        let (pk, sk) = g.keygen(&mut rng).unwrap();
        let sig = g.sign(&sk, b"message", b"", &mut rng).unwrap();
        assert!(g.verify(&pk, b"message", b"", &sig).unwrap());
        assert!(!g.verify(&pk, b"messagE", b"", &sig).unwrap());
        assert!(g.sign(&sk, b"m", b"ctx", &mut rng).is_err());
        let too_long = Signature::from_vec(vec![0; SIG_MAX + 1], Len::fixed(SIG_MAX + 1)).unwrap();
        assert!(matches!(
            g.verify(&pk, b"m", b"", &too_long),
            Err(Error::InvalidLength { .. })
        ));
    }
}
