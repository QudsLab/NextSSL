//! Adapter: gls254 (SUPERCOP crypto_dh) (ref) (verbatim C, symbols renamed `nextssl__gls254__*`) -> nextssl `Kex`.
//! Generated wiring, no crypto logic (SUPERCOP `crypto_dh` API). The upstream has no deterministic
//! seed: `seed = 0`, `keypair_from_seed` is `Unsupported` and `keypair` draws from the caller's
//! EntropySource through the shim's `randombytes`. `agree` rejects an all-zero shared secret and a
//! nonzero C return code (`InvalidInput`), never returning a zero secret.

use nextssl_core::{
    EntropySource, Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret,
    Sizes, Zeroizing,
};

const PK: usize = 64;
const SK: usize = 32;
const SS: usize = 64;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__gls254__crypto_dh_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__gls254__crypto_dh"]
        pub fn dh(s: *mut u8, pk: *const u8, sk: *const u8) -> c_int;
        #[link_name = "nextssl__gls254__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__gls254__rng_failed"]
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
        // SAFETY: pk/sk are valid for PK/SK bytes, the sizes of the upstream api.h.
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

    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        if sk.len() != SK {
            return Err(len_err("sk", sk.len(), SK, SK));
        }
        if peer_pk.len() != PK {
            return Err(len_err("pk", peer_pk.len(), PK, PK));
        }
        // pk = x || y (32 bytes each). On y^2 + xy = x^3 + ax^2 + b over a binary field the only point with x = 0 is
        // the point of order 2 (the cofactor is 2): a low-order peer key, rejected. The upstream does no point checks.
        if peer_pk.as_bytes()[..32].iter().fold(0u8, |a, b| a | b) == 0 {
            return Err(Error::InvalidInput("low-order peer public key (x = 0)"));
        }
        let mut ss = Zeroizing::new(vec![0u8; SS]);
        // SAFETY: ss is valid for SS bytes; pk/sk are valid for PK/SK bytes (lengths checked above).
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::dh(
                ss.as_mut_ptr(),
                peer_pk.as_bytes().as_ptr(),
                sk.as_bytes().as_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput("invalid peer public key"));
        }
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
            &(0..65536u64)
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
        assert_eq!(pa.len(), PK);
        assert_eq!(k.agree(&sa, &pb).unwrap(), k.agree(&sb, &pa).unwrap());
        let seed = Seed::from_bytes(&[], Len::fixed(0)).unwrap();
        assert!(matches!(
            k.keypair_from_seed(&seed),
            Err(Error::Unsupported)
        ));
        let short = PublicKey::from_vec(vec![0; PK - 1], Len::fixed(PK - 1)).unwrap();
        assert!(matches!(
            k.agree(&sa, &short),
            Err(Error::InvalidLength { .. })
        ));
        let mut dry = FixedEntropy::new(&[0u8; 1]);
        assert!(k.keypair(&mut dry).is_err());
    }
}
