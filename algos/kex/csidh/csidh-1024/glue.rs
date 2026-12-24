//! Adapter: CSIDH-1024 (Castryck, Lange, Martindale, Panny, Renes), verbatim C upstream (symbols renamed `nextssl__csidh_1024__*`) -> nextssl `Kex`.
//! Generated wiring, no crypto logic. Reference code in variable time; the peer key is validated with random points, so the agreement needs randomness.
//! Randomness comes only from the caller's EntropySource; there is no key pair from a seed (`seed = 0`).

use nextssl_core::{
    EntropySource, Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret,
    Sizes, Zeroizing,
};
use std::sync::Mutex;

const PK: usize = 128;
const SK: usize = 130;
const SS: usize = 128;

static LOCK: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__csidh_1024__shim_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__csidh_1024__shim_agree"]
        pub fn agree(ss: *mut u8, pk: *const u8, sk: *const u8) -> c_int;
        #[link_name = "nextssl__csidh_1024__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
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

/// Runs `f` (a C call) with `rng` installed as the source of the upstream's `randombytes` and maps
/// the shim's return code.
#[allow(unsafe_code)]
fn with_rng(rng: &mut dyn EntropySource, f: impl FnOnce() -> i32) -> Result<()> {
    struct Scope;
    impl Drop for Scope {
        fn drop(&mut self) {
            // SAFETY: clears the thread-local callback installed below.
            unsafe { ffi::rng_set(None, core::ptr::null_mut()) }
        }
    }
    let _guard = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut r: &mut dyn EntropySource = rng;
    let ctx = (&mut r as *mut &mut dyn EntropySource).cast::<core::ffi::c_void>();
    // SAFETY: `ctx` outlives the scope; the callback matches FillFn.
    unsafe { ffi::rng_set(Some(ffi::fill_cb), ctx) };
    let _scope = Scope;
    match f() {
        0 => Ok(()),
        -1 => Err(Error::InvalidInput("invalid peer public key")),
        -2 => Err(Error::InvalidInput("invalid private key")),
        -3 => Err(Error::EntropyFailure("entropy source failed during C call")),
        _ => Err(Error::Backend("upstream call failed")),
    }
}

fn len_err(what: &'static str, got: usize, want: usize) -> Error {
    Error::InvalidLength {
        what,
        got,
        min: want,
        max: want,
    }
}

struct X;

impl Kex for X {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ss: Some(Len::fixed(SS)),
            seed: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keypair_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keypair(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let mut pk = vec![0u8; PK];
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        // SAFETY: pk/sk are valid for PK/SK bytes (sizes asserted at compile time in shim.c).
        #[allow(unsafe_code)]
        with_rng(rng, || unsafe {
            ffi::keypair(pk.as_mut_ptr(), sk.as_mut_ptr())
        })?;
        Ok((
            PublicKey::from_vec(pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    fn agree(&self, _sk: &PrivateKey, _peer_pk: &PublicKey) -> Result<SharedSecret> {
        Err(Error::Unsupported)
    }

    fn agree_needs_rng(&self) -> bool {
        true
    }

    fn agree_with_rng(
        &self,
        sk: &PrivateKey,
        peer_pk: &PublicKey,
        rng: &mut dyn EntropySource,
    ) -> Result<SharedSecret> {
        if sk.len() != SK {
            return Err(len_err("sk", sk.len(), SK));
        }
        if peer_pk.len() != PK {
            return Err(len_err("pk", peer_pk.len(), PK));
        }
        if peer_pk.as_bytes().iter().all(|&b| b == 0) {
            return Err(Error::InvalidInput("peer public key is all zero"));
        }
        let mut ss = Zeroizing::new(vec![0u8; SS]);
        // SAFETY: ss is valid for SS bytes; pk/sk are valid for PK/SK bytes (lengths checked above).
        #[allow(unsafe_code)]
        with_rng(rng, || unsafe {
            ffi::agree(
                ss.as_mut_ptr(),
                peer_pk.as_bytes().as_ptr(),
                sk.as_bytes().as_ptr(),
            )
        })?;
        // Constant time: OR every byte, compare once.
        let acc = ss.iter().fold(0u8, |a, b| a | b);
        if acc == 0 {
            return Err(Error::InvalidInput("shared secret is all-zero"));
        }
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kex>> {
    Ok(Box::new(X))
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

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let mut rng = Stream(7);
        for v in j["vectors"].as_array().unwrap() {
            let sk = PrivateKey::from_bytes(&unhex(&v["sk_hex"]), Len::fixed(SK)).unwrap();
            let peer = PublicKey::from_bytes(&unhex(&v["peer_pk_hex"]), Len::fixed(PK)).unwrap();
            assert_eq!(
                X.agree_with_rng(&sk, &peer, &mut rng).unwrap().as_bytes(),
                unhex(&v["ss_hex"])
            );
        }
        let (a, sk) = X.keypair(&mut rng).unwrap();
        let (peer, sk2) = X.keypair(&mut rng).unwrap();
        let s = X.agree_with_rng(&sk, &peer, &mut rng).unwrap();
        let (peer, sk) = (a, sk2);
        assert_eq!(X.agree_with_rng(&sk, &peer, &mut rng).unwrap(), s);
        let peer = PublicKey::from_bytes(&[1; PK - 1], Len::fixed(PK - 1)).unwrap();
        assert!(matches!(
            X.agree_with_rng(&sk, &peer, &mut rng),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    fn entropy_failure_is_an_error() {
        let mut dry = nextssl_core::testing::FixedEntropy::new(&[0u8; 1]);
        assert!(X.keypair(&mut dry).is_err());
    }
}
