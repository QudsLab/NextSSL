//! Adapter: kumjacfp127g (SUPERCOP crypto_dh, H. Hisil; x86-64 assembly translated instruction by instruction to C,
//! symbols renamed `nextssl__kumjacfp127g__*`) -> nextssl `Kex`. Generated wiring, no crypto logic.
//!
//! Research curve. No timing-safety claim. Public keys are not validated by the upstream. No
//! deterministic seed: `seed = 0`. An all-zero peer key or shared secret is `Err(InvalidInput)`. The
//! upstream keeps global state, so calls into it are serialised.

use nextssl_core::{
    EntropySource, Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret,
    Sizes, Zeroizing,
};
use std::sync::Mutex;

const PK: usize = 48;
const SK: usize = 32;
const SS: usize = 48;

static LOCK: Mutex<()> = Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__kumjacfp127g__keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__kumjacfp127g__agree"]
        pub fn agree(ss: *mut u8, pk: *const u8, sk: *const u8) -> c_int;
        #[link_name = "nextssl__kumjacfp127g__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
    }

    /// Trampoline called by the C `ns_rand`; fills `out[..n]` from the active EntropySource.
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

/// Runs `f` (a C call) with `rng` installed as the source of the upstream's `rand` and maps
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
    status(f())
}

/// Maps the shim's return code.
fn status(rc: i32) -> Result<()> {
    match rc {
        0 => Ok(()),
        -1 => Err(Error::InvalidInput("invalid peer public key")),
        -2 => Err(Error::InvalidInput("invalid private key")),
        -3 => Err(Error::EntropyFailure("entropy source failed during C call")),
        _ => Err(Error::Backend("curve computation failed")),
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

    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        if sk.len() != SK {
            return Err(len_err("sk", sk.len(), SK));
        }
        if peer_pk.len() != PK {
            return Err(len_err("pk", peer_pk.len(), PK));
        }
        if peer_pk.as_bytes().iter().all(|&b| b == 0) {
            return Err(Error::InvalidInput("peer public key is all-zero"));
        }
        let mut ss = Zeroizing::new(vec![0u8; SS]);
        // SAFETY: ss is valid for SS bytes; pk/sk are valid for PK/SK bytes (lengths checked above).
        #[allow(unsafe_code)]
        let rc = {
            let _guard = LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            unsafe {
                ffi::agree(
                    ss.as_mut_ptr(),
                    peer_pk.as_bytes().as_ptr(),
                    sk.as_bytes().as_ptr(),
                )
            }
        };
        status(rc)?;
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
    use nextssl_core::testing::FixedEntropy;

    fn entropy() -> FixedEntropy {
        FixedEntropy::new(
            &(0..1u64 << 22)
                .map(|i| {
                    let x = (i + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    let x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    let x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    (x ^ (x >> 31)) as u8
                })
                .collect::<Vec<u8>>(),
        )
    }

    #[test]
    fn agree_both_ways_and_errors() {
        let k = new(&Params::new()).unwrap();
        let mut rng = entropy();
        let (pa, sa) = k.keypair(&mut rng).unwrap();
        let (pb, sb) = k.keypair(&mut rng).unwrap();
        assert_eq!(k.agree(&sa, &pb).unwrap(), k.agree(&sb, &pa).unwrap());
        let zero = PublicKey::from_vec(vec![0; PK], Len::fixed(PK)).unwrap();
        assert!(k.agree(&sa, &zero).is_err());
        let short = PublicKey::from_vec(vec![0; PK - 1], Len::fixed(PK - 1)).unwrap();
        assert!(matches!(
            k.agree(&sa, &short),
            Err(Error::InvalidLength { .. })
        ));
        let mut dry = FixedEntropy::new(&[0u8; 1]);
        assert!(k.keypair(&mut dry).is_err());
    }
}
