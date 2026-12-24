//! Adapter: ROLLO-III-256 (NIST round 2 reference) (verbatim C, symbols renamed `nextssl__rollo_iii_256__*`) -> nextssl `Kem`.
//! Generated wiring, no crypto logic. Randomness comes only from the caller's EntropySource (`seed = 0`, `coins = 0`).
//! The return code of decapsulation is ignored: the scheme's own rejection output is passed on unchanged.

extern crate nextssl_ntl as _;
extern crate nextssl_ossl_min as _;
use nextssl_core::{
    Ciphertext, EntropySource, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed,
    SharedSecret, Sizes, Zeroizing,
};

const PK: usize = 1138;
const SK: usize = 40;
const CT: usize = 2196;
const SS: usize = 64;

/// The upstream field code crashes when `unsigned long` is 32 bits (Windows, wasm32), so the C++ is not built there and every
/// operation reports `Unsupported`.
const UNSUPPORTED: bool = cfg!(any(windows, target_arch = "wasm32"));

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    #[cfg(not(any(windows, target_arch = "wasm32")))]
    extern "C" {
        #[link_name = "nextssl__rollo_iii_256__ns_kem_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__rollo_iii_256__ns_kem_enc"]
        pub fn enc(ct: *mut u8, ss: *mut u8, pk: *const u8) -> c_int;
        #[link_name = "nextssl__rollo_iii_256__ns_kem_dec"]
        pub fn dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> c_int;
        #[link_name = "nextssl__rollo_iii_256__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__rollo_iii_256__rng_failed"]
        pub fn rng_failed() -> c_int;
    }
    #[cfg(any(windows, target_arch = "wasm32"))]
    pub unsafe fn keypair(_pk: *mut u8, _sk: *mut u8) -> c_int {
        -1
    }
    #[cfg(any(windows, target_arch = "wasm32"))]
    pub unsafe fn enc(_ct: *mut u8, _ss: *mut u8, _pk: *const u8) -> c_int {
        -1
    }
    #[cfg(any(windows, target_arch = "wasm32"))]
    pub unsafe fn dec(_ss: *mut u8, _ct: *const u8, _sk: *const u8) -> c_int {
        -1
    }
    #[cfg(any(windows, target_arch = "wasm32"))]
    pub unsafe fn rng_set(_f: Option<FillFn>, _ctx: *mut c_void) {}
    #[cfg(any(windows, target_arch = "wasm32"))]
    pub unsafe fn rng_failed() -> c_int {
        0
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

/// The upstream keeps mutable static state (its seed expander): every C call runs under this lock.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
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

struct K;

impl Kem for K {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ct: Some(Len::fixed(CT)),
            ss: Some(Len::fixed(SS)),
            seed: Some(Len::fixed(0)),
            coins: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        if UNSUPPORTED {
            return Err(Error::Unsupported);
        }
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

    fn encaps_from_coins(
        &self,
        _pk: &PublicKey,
        _coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        Err(Error::Unsupported)
    }

    fn encaps(
        &self,
        pk: &PublicKey,
        rng: &mut dyn EntropySource,
    ) -> Result<(Ciphertext, SharedSecret)> {
        if UNSUPPORTED {
            return Err(Error::Unsupported);
        }
        if pk.len() != PK {
            return Err(len_err("pk", pk.len(), PK, PK));
        }
        let mut ct = vec![0u8; CT];
        let mut ss = Zeroizing::new(vec![0u8; SS]);
        // SAFETY: ct/ss/pk are valid for CT/SS/PK bytes (pk length checked above).
        #[allow(unsafe_code)]
        let rc = with_rng(rng, || unsafe {
            ffi::enc(ct.as_mut_ptr(), ss.as_mut_ptr(), pk.as_bytes().as_ptr())
        })?;
        if rc != 0 {
            return Err(Error::Backend("encapsulation failed"));
        }
        Ok((
            Ciphertext::from_vec(ct, Len::fixed(CT))?,
            SharedSecret::from_bytes(&ss, Len::fixed(SS))?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        if UNSUPPORTED {
            return Err(Error::Unsupported);
        }
        if sk.len() != SK {
            return Err(len_err("sk", sk.len(), SK, SK));
        }
        if ct.len() != CT {
            return Err(len_err("ct", ct.len(), CT, CT));
        }
        let mut ss = Zeroizing::new(vec![0u8; SS]);
        // SAFETY: ss/ct/sk are valid for SS/CT/SK bytes (lengths checked above).
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::dec(
                ss.as_mut_ptr(),
                ct.as_bytes().as_ptr(),
                sk.as_bytes().as_ptr(),
            )
        };
        // The upstream reported a failure and wrote no secret: an error, never the all-zero buffer. (A failure
        // code next to a written secret is implicit rejection, and that secret is returned.)
        if rc != 0 && ss.iter().all(|b| *b == 0) {
            return Err(Error::Backend("decapsulation failed"));
        }
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(K))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;

    #[test]
    fn roundtrip_and_lengths() {
        let k = new(&Params::new()).unwrap();
        if UNSUPPORTED {
            let mut r0 = FixedEntropy::new(&[0u8; 16]);
            assert!(matches!(k.keygen(&mut r0), Err(Error::Unsupported)));
            return;
        }
        // A constant byte pattern gives degenerate low-rank samples on a 32-bit `unsigned long` (Windows) and the rejection loop never ends;
        // a scrambled counter stream behaves like real entropy on every target.
        let stream: Vec<u8> = (0..65536u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        let mut rng = FixedEntropy::new(&stream);
        let (pk, sk) = k.keygen(&mut rng).unwrap();
        let (ct, ss) = k.encaps(&pk, &mut rng).unwrap();
        assert_eq!(k.decaps(&sk, &ct).unwrap(), ss);
        let short = Ciphertext::from_vec(vec![0; CT - 1], Len::fixed(CT - 1)).unwrap();
        assert!(matches!(
            k.decaps(&sk, &short),
            Err(Error::InvalidLength { .. })
        ));
        let mut dry = FixedEntropy::new(&[0u8; 1]);
        assert!(k.keygen(&mut dry).is_err());
    }
}
