//! Adapter: PQClean `hufu (HuFu-noKATs/HuFu/Reference_Implementation/crypto_sign/HuFu_NIST3)` (verbatim C, symbols renamed `nextssl__hufu__*`) -> nextssl `Sign`.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Randomness comes only from the
//! caller's EntropySource; there is no deterministic seed (`seed = 0`) and no context string
//! (`ctx = 0`: a non-empty ctx is an error, never ignored).

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

const PK: usize = 2228256;
const SK: usize = 23172960;
const SIG_MAX: usize = 3580;
const SIG_MIN: usize = 1;
const SALT: usize = 40;
/// sign.c packs be16 sig_len || signature || message || 40-byte salt into PARAM_SIG_BYTES (3580) and retries until
/// that fits; signatures are ~3490 bytes, so longer messages would never finish. Longer messages are an error.
const MSG_MAX: usize = 32;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__hufu__crypto_sign_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__hufu__crypto_sign"]
        pub fn sign(
            sm: *mut u8,
            smlen: *mut core::ffi::c_ulonglong,
            m: *const u8,
            mlen: core::ffi::c_ulonglong,
            sk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__hufu__crypto_sign_open"]
        pub fn open(
            m: *mut u8,
            mlen: *mut core::ffi::c_ulonglong,
            sm: *const u8,
            smlen: core::ffi::c_ulonglong,
            pk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__hufu__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__hufu__rng_failed"]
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
        if msg.len() > MSG_MAX {
            return Err(len_err("message", msg.len(), 0, MSG_MAX));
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
        // Upstream layout (sign.c): be16 sig_len || signature || message || salt. The stored signature is sm
        // without the message. Anything else is an error, never guessed.
        let at = 2 + (((sm[0] as usize) << 8) | sm[1] as usize);
        if smlen < at + msg.len() || sm[at..at + msg.len()] != *msg {
            return Err(Error::Backend(
                "signed message does not hold the message at the upstream offset",
            ));
        }
        sm.truncate(smlen);
        sm.drain(at..at + msg.len());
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
        let s = sig.as_bytes();
        if s.len() < 2 {
            return Ok(false);
        }
        let at = 2 + (((s[0] as usize) << 8) | s[1] as usize);
        // PARAM_SALT_BYTES of salt follow the compressed part; the upstream subtracts both without a check.
        if s.len() < at + SALT {
            return Ok(false);
        }
        let mut sm = Vec::with_capacity(sig.len() + msg.len());
        sm.extend_from_slice(&s[..at]);
        sm.extend_from_slice(msg);
        sm.extend_from_slice(&s[at..]);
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

    #[test]
    fn roundtrip_and_rejects() {
        // The upstream keeps large arrays on the stack (more than a 2 MiB test thread has); run on a
        // thread with room for them, as the registry smoke does.
        // wasm has no threads; its stack is already 64 MiB (link argument in docker/test.sh).
        if cfg!(target_family = "wasm") {
            roundtrip_and_rejects_body();
        } else {
            std::thread::Builder::new()
                .stack_size(64 << 20)
                .spawn(roundtrip_and_rejects_body)
                .unwrap()
                .join()
                .unwrap();
        }
    }

    fn roundtrip_and_rejects_body() {
        let g = new(&Params::new()).unwrap();
        let mut rng = FixedEntropy::new(
            // varied bytes: rejection samplers draw until a candidate fits, so a constant byte never terminates
            &(0..1048576u64)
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
        let no_salt = vec![0u8; 2];
        let n = no_salt.len();
        let no_salt = Signature::from_vec(no_salt, Len::fixed(n)).unwrap();
        assert!(!g.verify(&pk, b"", b"", &no_salt).unwrap());
        let short_salt = vec![0u8; 2 + SALT - 1];
        let n = short_salt.len();
        let short_salt = Signature::from_vec(short_salt, Len::fixed(n)).unwrap();
        assert!(!g.verify(&pk, b"", b"", &short_salt).unwrap());
        let huge = vec![0xffu8; 2 + SALT];
        let n = huge.len();
        let huge = Signature::from_vec(huge, Len::fixed(n)).unwrap();
        assert!(!g.verify(&pk, b"", b"", &huge).unwrap());
    }
}
