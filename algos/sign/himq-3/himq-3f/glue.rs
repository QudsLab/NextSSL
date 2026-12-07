//! Adapter: PQClean `HiMQ-3F (HiMQ_3.zip) (HiMQ-3/Reference_Implementation/HiMQ-3F)` (verbatim C, symbols renamed `nextssl__himq_3f__*`) -> nextssl `Sign`.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Randomness comes only from the
//! caller's EntropySource; there is no deterministic seed (`seed = 0`) and no context string
//! (`ctx = 0`: a non-empty ctx is an error, never ignored).

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

// The upstream api.h declares pk 125400 / sk 11489, but its code writes M*N*N = 44*75*75 pk bytes and
// MM+NN+(eps+epswid*O3) = 1936+5625+16948 sk bytes (ASan: heap-buffer-overflow in gen_layer1).
// Sizes follow the code.
const PK: usize = 247500;
const SK: usize = 24509;
// The scheme signs a vector of M = 44 GF(256) elements and the signature is N = 75 elements. The upstream
// has no hash and no message framing (crypto_sign does not set smlen, crypto_sign_open returns nothing and
// writes the recomputed 44 bytes into `m`), so the adapter takes exactly MSG bytes and compares itself.
// Any other message length is an error: nothing is hashed, padded or truncated.
const MSG: usize = 44;
const SIG_MAX: usize = 75;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__himq_3f__crypto_sign_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8);
        #[link_name = "nextssl__himq_3f__crypto_sign"]
        pub fn sign(
            sm: *mut u8,
            smlen: *mut core::ffi::c_ulonglong,
            m: *const u8,
            mlen: core::ffi::c_ulonglong,
            sk: *const u8,
        );
        #[link_name = "nextssl__himq_3f__crypto_sign_open"]
        pub fn open(
            m: *mut u8,
            mlen: *mut core::ffi::c_ulonglong,
            sm: *const u8,
            smlen: core::ffi::c_ulonglong,
            pk: *const u8,
            // sign.h declares int; the definition returns nothing, so the value is never read. The
            // declared type still has to match: a different signature traps on wasm32.
        ) -> c_int;
        #[link_name = "nextssl__himq_3f__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__himq_3f__rng_failed"]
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
            sig: Some(Len::fixed(SIG_MAX)),
            // The message length the scheme takes (same convention as block-oriented MACs).
            block: Some(Len::fixed(MSG)),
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
        // crypto_sign_keypair returns void; an entropy failure is reported by with_rng.
        with_rng(rng, || unsafe {
            ffi::keypair(pk.as_mut_ptr(), sk.as_mut_ptr());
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
        if msg.len() != MSG {
            return Err(len_err("msg", msg.len(), MSG, MSG));
        }
        // The upstream reads *smlen as the length N of the signature vector it inverts (it never sets it).
        let mut sm = vec![0u8; SIG_MAX];
        let mut smlen = SIG_MAX as core::ffi::c_ulonglong;
        // SAFETY: sm is valid for N = 75 bytes (the whole signature vector); msg is valid for MSG = 44 bytes and
        // the sk length was checked above.
        #[allow(unsafe_code)]
        with_rng(rng, || unsafe {
            ffi::sign(
                sm.as_mut_ptr(),
                &mut smlen,
                msg.as_ptr(),
                MSG as core::ffi::c_ulonglong,
                sk.as_bytes().as_ptr(),
            );
        })?;
        Signature::from_vec(sm, Len::fixed(SIG_MAX))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        if !ctx.is_empty() {
            return Err(Error::InvalidInput("this algorithm has no context string"));
        }
        if pk.len() != PK {
            return Err(len_err("pk", pk.len(), PK, PK));
        }
        if sig.len() != SIG_MAX {
            return Err(len_err("sig", sig.len(), SIG_MAX, SIG_MAX));
        }
        if msg.len() != MSG {
            return Err(len_err("msg", msg.len(), MSG, MSG));
        }
        // crypto_sign_open evaluates the public map on the signature and writes *mlen = 44 results into `m`; it
        // has no return value, so the comparison with the message is done here.
        let mut m = [0u8; MSG];
        let mut mlen = MSG as core::ffi::c_ulonglong;
        // SAFETY: m is valid for MSG bytes, sig for N = 75 bytes (checked above), pk for PK bytes (checked above).
        #[allow(unsafe_code)]
        unsafe {
            let _ = ffi::open(
                m.as_mut_ptr(),
                &mut mlen,
                sig.as_bytes().as_ptr(),
                SIG_MAX as core::ffi::c_ulonglong,
                pk.as_bytes().as_ptr(),
            );
        }
        Ok(m[..] == *msg)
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
            &(0..1_048_576u64)
                .map(|i| {
                    let x = (i + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    let x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    let x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    (x ^ (x >> 31)) as u8
                })
                .collect::<Vec<u8>>(),
        );
        let (pk, sk) = g.keygen(&mut rng).unwrap();
        let msg: Vec<u8> = (0..MSG as u8).collect();
        let sig = g.sign(&sk, &msg, b"", &mut rng).unwrap();
        assert!(g.verify(&pk, &msg, b"", &sig).unwrap());
        let mut bad = msg.clone();
        bad[0] ^= 1;
        assert!(!g.verify(&pk, &bad, b"", &sig).unwrap());
        // only the exact message length is accepted, a context string is refused
        assert!(g.sign(&sk, b"short", b"", &mut rng).is_err());
        assert!(g.sign(&sk, &msg, b"ctx", &mut rng).is_err());
        let too_long = Signature::from_vec(vec![0; SIG_MAX + 1], Len::fixed(SIG_MAX + 1)).unwrap();
        assert!(matches!(
            g.verify(&pk, &msg, b"", &too_long),
            Err(Error::InvalidLength { .. })
        ));
    }
}
