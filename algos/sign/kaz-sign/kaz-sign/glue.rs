//! Adapter: PQClean `kaz-sign (KAZ-SIGN/Reference_Implementation/kaz458)` (verbatim C, symbols renamed `nextssl__kaz_sign__*`) -> nextssl `Sign`.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Randomness comes only from the
//! caller's EntropySource; there is no deterministic seed (`seed = 0`) and no context string
//! (`ctx = 0`: a non-empty ctx is an error, never ignored).

extern crate nextssl_bignum as _;
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

const PK: usize = 59;
const SK: usize = 77;
/// The signature is S1 (19 bytes) || S2 (58 bytes) || SALT (4 bytes), numbers left-padded with 0x20 (kaz_api.h
/// KAZ_DS_S1BYTES, KAZ_DS_S2BYTES, KAZ_DS_SALTBYTES). api.h's CRYPTO_BYTES (32) is the hash size, not a signature bound.
const S12: usize = 19 + 58;
const SALT: usize = 4;
const SIG_MAX: usize = S12 + SALT;
const SIG_MIN: usize = SIG_MAX;
/// Signing retries when the upstream encoding cannot represent the signature (see `sign`).
const SIGN_TRIES: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__kaz_sign__crypto_sign_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__kaz_sign__crypto_sign"]
        pub fn sign(
            sm: *mut u8,
            smlen: *mut core::ffi::c_ulonglong,
            m: *const u8,
            mlen: core::ffi::c_ulonglong,
            sk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__kaz_sign__crypto_sign_open"]
        pub fn open(
            m: *mut u8,
            mlen: *mut core::ffi::c_ulonglong,
            sm: *const u8,
            smlen: core::ffi::c_ulonglong,
            pk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__kaz_sign__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__kaz_sign__rng_failed"]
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

/// The secret key is ALPHA (18 bytes) || V (59 bytes) and the public key is V (KAZ_DS_KeyGen), both 0x20-padded.
fn public_from_secret(sk: &PrivateKey) -> Result<PublicKey> {
    PublicKey::from_vec(sk.as_bytes()[SK - PK..].to_vec(), Len::fixed(PK))
}

impl S {
    /// One upstream signing call. Returns S1 || S2 || SALT taken out of the signed message S1 || S2 || msg || SALT.
    fn sign_once(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        let mut sm = vec![0u8; msg.len() + SIG_MAX];
        let mut smlen: core::ffi::c_ulonglong = 0;
        // SAFETY: sm has room for msg + S1 + S2 + SALT, everything the upstream writes; msg/sk valid for their lengths.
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
        if rc != 0 || smlen as usize != sm.len() {
            return Err(Error::Backend("signing failed"));
        }
        // Layout is fixed (S1 || S2 || message || SALT). Anything else is an error, never guessed.
        if sm[S12..S12 + msg.len()] != *msg {
            return Err(Error::Backend(
                "signed message is not S1||S2||message||SALT",
            ));
        }
        let mut sig = Vec::with_capacity(SIG_MAX);
        sig.extend_from_slice(&sm[..S12]);
        sig.extend_from_slice(&sm[S12 + msg.len()..]);
        Signature::from_vec(sig, Len::fixed(SIG_MAX))
    }
}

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
        // The verifier strips leading 0x20 bytes from the message (it takes them for number padding), so such a
        // message can never verify: refuse it instead of returning a signature that is always rejected.
        if msg.first() == Some(&0x20) {
            return Err(Error::InvalidInput(
                "KAZ-SIGN cannot sign a message that starts with byte 0x20",
            ));
        }
        let pk = public_from_secret(sk)?;
        // The 0x20 padding is ambiguous when S1, S2 or (for an empty message) SALT starts with the byte 0x20: such a
        // signature is valid but the upstream verifier misparses it. Each try draws fresh randomness; a signature is
        // returned only after it verifies, so the caller never gets one that is always rejected.
        for _ in 0..SIGN_TRIES {
            let sig = self.sign_once(sk, msg, rng)?;
            if self.verify(&pk, msg, b"", &sig)? {
                return Ok(sig);
            }
        }
        Err(Error::Backend(
            "signing failed: no representable signature after retries",
        ))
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
        // Signed-message layout of the upstream: S1 || S2 || message || SALT.
        let mut sm = Vec::with_capacity(sig.len() + msg.len());
        sm.extend_from_slice(&sig.as_bytes()[..S12]);
        sm.extend_from_slice(msg);
        sm.extend_from_slice(&sig.as_bytes()[S12..]);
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
        assert!(matches!(
            g.sign(&sk, b" leading space", b"", &mut rng),
            Err(Error::InvalidInput(_))
        ));
        let empty = g.sign(&sk, b"", b"", &mut rng).unwrap();
        assert_eq!(empty.len(), SIG_MAX);
        assert!(g.verify(&pk, b"", b"", &empty).unwrap());
        let too_long = Signature::from_vec(vec![0; SIG_MAX + 1], Len::fixed(SIG_MAX + 1)).unwrap();
        assert!(matches!(
            g.verify(&pk, b"m", b"", &too_long),
            Err(Error::InvalidLength { .. })
        ));
    }
}
