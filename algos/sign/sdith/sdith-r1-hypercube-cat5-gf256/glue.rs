//! Adapter: SDitH round 1 hypercube variant, category 5, gf256 (reference implementation) (verbatim C, symbols renamed `nextssl__sdith_r1_hypercube_cat5_gf256__*`) -> nextssl `Sign`.
//! Generated wiring, no crypto logic. Randomness comes only from the caller's EntropySource; there is no deterministic seed
//! (`seed = 0`) and no context string (`ctx = 0`: a non-empty ctx is an error, never ignored). The key and signature sizes are the
//! package's own CRYPTO_*BYTES, exported by shim.c and read here (not written by hand); `META` is only a cross-check in the tests.
//! The upstream uses static buffers, so every call is serialised by a mutex.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use std::sync::Mutex;

/// (pk, sk, sig) as in algo.toml: taken from the package's KAT or from its api_h_gen.c formulas by the generator script.
#[allow(dead_code)]
const META: (usize, usize, usize) = (234, 812, 33992);

static LOCK: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__sdith_r1_hypercube_cat5_gf256__pk_bytes"]
        static PK_BYTES: usize;
        #[link_name = "nextssl__sdith_r1_hypercube_cat5_gf256__sk_bytes"]
        static SK_BYTES: usize;
        #[link_name = "nextssl__sdith_r1_hypercube_cat5_gf256__sig_bytes"]
        static SIG_BYTES: usize;
        #[link_name = "nextssl__sdith_r1_hypercube_cat5_gf256__nsw_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__sdith_r1_hypercube_cat5_gf256__nsw_sign"]
        pub fn sign(
            sig: *mut u8,
            siglen: *mut usize,
            m: *const u8,
            mlen: usize,
            sk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__sdith_r1_hypercube_cat5_gf256__nsw_verify"]
        pub fn verify(
            sig: *const u8,
            siglen: usize,
            m: *const u8,
            mlen: usize,
            pk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__sdith_r1_hypercube_cat5_gf256__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__sdith_r1_hypercube_cat5_gf256__rng_failed"]
        pub fn rng_failed() -> c_int;
        #[link_name = "nextssl__sdith_r1_hypercube_cat5_gf256__field_init"]
        pub fn field_init();
    }

    pub fn pk() -> usize {
        // SAFETY: a plain `const size_t` defined by shim.c, never written.
        unsafe { PK_BYTES }
    }
    pub fn sk() -> usize {
        // SAFETY: as above.
        unsafe { SK_BYTES }
    }
    pub fn sig() -> usize {
        // SAFETY: as above.
        unsafe { SIG_BYTES }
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
            pk: Some(Len::fixed(ffi::pk())),
            sk: Some(Len::fixed(ffi::sk())),
            sig: Some(Len::fixed(ffi::sig())),
            seed: Some(Len::fixed(0)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let (pkl, skl) = (ffi::pk(), ffi::sk());
        let mut pk = vec![0u8; pkl];
        let mut sk = Zeroizing::new(vec![0u8; skl]);
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: pk/sk are valid for the exact sizes of the upstream API (CRYPTO_PUBLICKEYBYTES / CRYPTO_SECRETKEYBYTES).
        #[allow(unsafe_code)]
        let rc = with_rng(rng, || unsafe {
            ffi::keypair(pk.as_mut_ptr(), sk.as_mut_ptr())
        })?;
        if rc != 0 {
            return Err(Error::Backend("keypair failed"));
        }
        Ok((
            PublicKey::from_vec(pk, Len::fixed(pkl))?,
            PrivateKey::from_bytes(&sk, Len::fixed(skl))?,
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
        let (skl, sigl) = (ffi::sk(), ffi::sig());
        if sk.len() != skl {
            return Err(len_err("sk", sk.len(), skl, skl));
        }
        let mut sig = vec![0u8; sigl];
        let mut siglen: usize = 0;
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: sig is valid for the signature size, msg/sk for their lengths (sk length checked above).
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
        if rc != 0 || siglen != sigl {
            return Err(Error::Backend("signing failed"));
        }
        Signature::from_vec(sig, Len::fixed(sigl))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        if !ctx.is_empty() {
            return Err(Error::InvalidInput("this algorithm has no context string"));
        }
        let (pkl, sigl) = (ffi::pk(), ffi::sig());
        if pk.len() != pkl {
            return Err(len_err("pk", pk.len(), pkl, pkl));
        }
        if sig.len() != sigl {
            return Err(len_err("sig", sig.len(), sigl, sigl));
        }
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: sig/msg/pk are valid for the lengths passed (checked above).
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
/// The upstream sets its GF(256) / GF(2^32) multiplication function pointers in field_init(), which only
/// crypto_sign_keypair calls: signing or verifying in a process that never generated a key called a null pointer
/// (verify of the official KAT crashed). Every operation goes through `new`, which runs field_init once.
static FIELD_INIT: std::sync::Once = std::sync::Once::new();

pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    // SAFETY: field_init only stores the addresses of the upstream's own multiplication routines in its globals;
    // Once runs it exactly once, before any other call into the upstream through this constructor's result.
    #[allow(unsafe_code)]
    FIELD_INIT.call_once(|| unsafe { ffi::field_init() });
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn sizes_match_package_constants() {
        assert_eq!((ffi::pk(), ffi::sk(), ffi::sig()), META);
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.pk, Some(Len::fixed(META.0)));
        assert_eq!(s.sk, Some(Len::fixed(META.1)));
        assert_eq!(s.sig, Some(Len::fixed(META.2)));
    }

    /// Verify-only vectors from the package's KAT (the KAT generator needs the NIST DRBG, which is not wired).
    #[test]
    fn kat_verify_only() {
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("kat.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let g = new(&Params::new()).unwrap();
        for v in doc["vectors"].as_array().unwrap() {
            let pk = PublicKey::from_vec(unhex(v["pk_hex"].as_str().unwrap()), Len::fixed(META.0))
                .unwrap();
            let msg = unhex(v["msg_hex"].as_str().unwrap());
            let sig =
                Signature::from_vec(unhex(v["sig_hex"].as_str().unwrap()), Len::fixed(META.2))
                    .unwrap();
            assert!(g.verify(&pk, &msg, b"", &sig).unwrap(), "{}", v["id"]);
            let mut bad = msg.clone();
            bad.push(0);
            assert!(
                !g.verify(&pk, &bad, b"", &sig).unwrap(),
                "{} modified message accepted",
                v["id"]
            );
        }
    }

    #[test]
    fn roundtrip_and_rejects() {
        let g = new(&Params::new()).unwrap();
        let mut rng = FixedEntropy::new(&{
            let mut v = vec![0u8; 1 << 22];
            let mut x = 0x9E37_79B9_7F4A_7C15u64;
            for b in v.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x as u8;
            }
            v
        });
        let (pk, sk) = g.keygen(&mut rng).unwrap();
        let sig = g.sign(&sk, b"message", b"", &mut rng).unwrap();
        assert!(g.verify(&pk, b"message", b"", &sig).unwrap());
        assert!(!g.verify(&pk, b"messagf", b"", &sig).unwrap());
        assert!(matches!(
            g.sign(&sk, b"m", b"ctx", &mut rng),
            Err(Error::InvalidInput(_))
        ));
        let mut dry = FixedEntropy::new(&[0u8; 1]);
        assert!(g.keygen(&mut dry).is_err());
    }
}
