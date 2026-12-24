//! Adapter: PQClean `wave round 1 Wave1644 (Wave1644)` (verbatim C, symbols renamed `nextssl__wave1644_r1__*`) -> nextssl `Sign`.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Randomness comes only from the
//! caller's EntropySource; there is no deterministic seed (`seed = 0`) and no context string
//! (`ctx = 0`: a non-empty ctx is an error, never ignored).

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

const PK: usize = 13632308;
const SK: usize = 36359;
const SIG_MAX: usize = 1644;
/// Layout of the upstream signed message `sm`: `true` = message || signature, `false` = NIST
/// signature || message. Per-scheme, never guessed (set from the designers' KAT when there is one).
const MSG_FIRST: bool = false;
const SIG_MIN: usize = 1;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__wave1644_r1__crypto_sign_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__wave1644_r1__crypto_sign"]
        pub fn sign(
            sm: *mut u8,
            smlen: *mut core::ffi::c_ulonglong,
            m: *const u8,
            mlen: core::ffi::c_ulonglong,
            sk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__wave1644_r1__crypto_sign_open"]
        pub fn open(
            m: *mut u8,
            mlen: *mut core::ffi::c_ulonglong,
            sm: *const u8,
            smlen: core::ffi::c_ulonglong,
            pk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__wave1644_r1__ns_signed_len"]
        pub fn signed_len(sig: *const u8, siglen: usize) -> usize;
        #[link_name = "nextssl__wave1644_r1__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__wave1644_r1__rng_failed"]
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
        let mut sm = vec![0u8; msg.len() + SIG_MAX];
        let mut smlen: core::ffi::c_ulonglong = 0;
        // SAFETY: sm has room for msg + SIG_MAX bytes (the NIST bound); msg/sk valid for their lengths.
        #[allow(unsafe_code)]
        let rc = with_rng(rng, || unsafe {
            ffi::sign(
                sm.as_mut_ptr(),
                &mut smlen,
                msg.as_ptr(),
                msg.len() as core::ffi::c_ulonglong,
                sk.as_bytes().as_ptr(),
            )
        })?;
        let smlen = smlen as usize;
        if rc != 0 || smlen < msg.len() || smlen > sm.len() {
            return Err(Error::Backend("signing failed"));
        }
        let siglen = smlen - msg.len();
        if !(SIG_MIN..=SIG_MAX).contains(&siglen) {
            return Err(Error::Backend(
                "signing failed: unexpected signature length",
            ));
        }
        // Layout is fixed per scheme (MSG_FIRST). Anything else is an error, never guessed.
        if MSG_FIRST {
            if sm[..msg.len()] != *msg {
                return Err(Error::Backend("signed message is not message||signature"));
            }
            sm.copy_within(msg.len()..smlen, 0);
        } else if sm[siglen..smlen] != *msg {
            return Err(Error::Backend("signed message is not signature||message"));
        }
        sm.truncate(siglen);
        Signature::from_vec(sm, Len::range(SIG_MIN, SIG_MAX))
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
        // The upstream reads a salt after a variable-length body without checking that it is there, so the
        // body it would consume plus the salt must be exactly the signature.
        // SAFETY: sig is valid for sig.len() bytes and is only read.
        #[allow(unsafe_code)]
        let used = unsafe { ffi::signed_len(sig.as_bytes().as_ptr(), sig.len()) };
        if used != sig.len() {
            return Ok(false);
        }
        let mut sm = Vec::with_capacity(sig.len() + msg.len());
        if MSG_FIRST {
            sm.extend_from_slice(msg);
            sm.extend_from_slice(sig.as_bytes());
        } else {
            sm.extend_from_slice(sig.as_bytes());
            sm.extend_from_slice(msg);
        }
        let mut m = vec![0u8; sm.len()];
        let mut mlen: core::ffi::c_ulonglong = 0;
        // SAFETY: m and sm are valid for sm.len() bytes; pk length checked above.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::open(
                m.as_mut_ptr(),
                &mut mlen,
                sm.as_ptr(),
                sm.len() as core::ffi::c_ulonglong,
                pk.as_bytes().as_ptr(),
            )
        };
        Ok(rc == 0 && mlen as usize == msg.len() && m[..msg.len()] == *msg)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;

    /// Light test (the full round trip is a deep test, run with --ignored): instantiates the
    /// algorithm, reads its sizes and checks that a wrong-length input is rejected before any
    /// C code runs.
    #[test]
    fn light_sizes_and_length_checks() {
        use nextssl_core::{Error, Len, PublicKey, Signature};
        let g = new(&nextssl_core::Params::new()).unwrap();
        let s = g.sizes();
        let pk_len = s.pk.expect("pk size");
        let pk = PublicKey::from_vec(vec![0; pk_len.max()], pk_len).unwrap();
        let n = s.sig.expect("sig size").max() + 1;
        let long = Signature::from_vec(vec![0; n], Len::fixed(n)).unwrap();
        assert!(matches!(
            g.verify(&pk, b"m", b"", &long),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    #[ignore = "deep test (~68 s in CI): run with --ignored"]
    fn roundtrip_and_rejects() {
        let g = new(&Params::new()).unwrap();
        let mut rng = FixedEntropy::new(
            &(0..8192u64)
                .map(|i| {
                    let x = (i + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    let x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    let x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    (x ^ (x >> 31)) as u8
                })
                .collect::<Vec<u8>>(),
        );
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

    #[test]
    fn rejects_malformed_signature() {
        use nextssl_core::{Len, PublicKey, Signature};
        let g = new(&nextssl_core::Params::new()).unwrap();
        let pk = PublicKey::from_vec(vec![0; PK], Len::fixed(PK)).unwrap();
        let tiny = vec![0u8; 1];
        let n = tiny.len();
        let tiny = Signature::from_vec(tiny, Len::fixed(n)).unwrap();
        assert!(!g.verify(&pk, b"", b"", &tiny).unwrap());
        let salt_only = vec![0u8; 32];
        let n = salt_only.len();
        let salt_only = Signature::from_vec(salt_only, Len::fixed(n)).unwrap();
        assert!(!g.verify(&pk, b"", b"", &salt_only).unwrap());
        let zeros = vec![0u8; SIG_MAX];
        let n = zeros.len();
        let zeros = Signature::from_vec(zeros, Len::fixed(n)).unwrap();
        assert!(!g.verify(&pk, b"m", b"", &zeros).unwrap());
        let ones = vec![0xffu8; 100];
        let n = ones.len();
        let ones = Signature::from_vec(ones, Len::fixed(n)).unwrap();
        assert!(!g.verify(&pk, b"", b"", &ones).unwrap());
    }
}
