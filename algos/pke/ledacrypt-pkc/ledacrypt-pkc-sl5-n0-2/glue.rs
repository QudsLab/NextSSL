//! Adapter: ledacrypt-pkc category 5, n0=2 (NIST package, verbatim C, symbols renamed `nextssl__ledacrypt_pkc_sl5_n0_2__*`) -> nextssl `Pke`.
//! Generated wiring, no crypto logic. Randomness only from the caller. No label. The ciphertext has the fixed size
//! `CT`; plaintext 1..=`MAX_PT` bytes (the upstream's own limit). Every decryption failure is `AuthenticationFailed`.

extern crate nextssl_ossl_min as _;
use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};

const PK: usize = 11136;
const SK: usize = 41;
const CT: usize = 22272;
const MAX_PT: usize = 11083;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__ledacrypt_pkc_sl5_n0_2__crypto_encrypt_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__ledacrypt_pkc_sl5_n0_2__crypto_encrypt"]
        pub fn enc(
            c: *mut u8,
            clen: *mut core::ffi::c_ulonglong,
            m: *const u8,
            mlen: core::ffi::c_ulonglong,
            pk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__ledacrypt_pkc_sl5_n0_2__crypto_encrypt_open"]
        pub fn open(
            m: *mut u8,
            mlen: *mut core::ffi::c_ulonglong,
            c: *const u8,
            clen: core::ffi::c_ulonglong,
            sk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__ledacrypt_pkc_sl5_n0_2__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__ledacrypt_pkc_sl5_n0_2__rng_failed"]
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

struct P;

impl Pke for P {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ct: Some(Len::fixed(CT)),
            out: Some(Len::range(1, MAX_PT)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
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

    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        if !label.is_empty() {
            return Err(Error::InvalidInput("this algorithm has no label"));
        }
        if pk.len() != PK {
            return Err(len_err("pk", pk.len(), PK, PK));
        }
        if pt.is_empty() || pt.len() > MAX_PT {
            return Err(len_err("plaintext", pt.len(), 1, MAX_PT));
        }
        let mut ct = vec![0u8; CT];
        let mut clen: core::ffi::c_ulonglong = 0;
        // SAFETY: ct has the upstream's fixed ciphertext size; pt and pk are valid for their lengths
        // (both checked above).
        #[allow(unsafe_code)]
        let rc = with_rng(rng, || unsafe {
            ffi::enc(
                ct.as_mut_ptr(),
                &mut clen,
                pt.as_ptr(),
                pt.len() as core::ffi::c_ulonglong,
                pk.as_bytes().as_ptr(),
            )
        })?;
        let clen = clen as usize;
        if rc != 0 || clen != CT {
            return Err(Error::Backend("encryption failed"));
        }
        Ok(ct)
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !label.is_empty() {
            return Err(Error::InvalidInput("this algorithm has no label"));
        }
        if sk.len() != SK {
            return Err(len_err("sk", sk.len(), SK, SK));
        }
        if ct.len() != CT {
            return Err(len_err("ct", ct.len(), CT, CT));
        }
        let mut m = Zeroizing::new(vec![0u8; ct.len()]);
        let mut mlen: core::ffi::c_ulonglong = 0;
        // SAFETY: m has CT bytes, more than the longest plaintext; ct and sk are valid for their lengths
        // (both checked above).
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::open(
                m.as_mut_ptr(),
                &mut mlen,
                ct.as_ptr(),
                ct.len() as core::ffi::c_ulonglong,
                sk.as_bytes().as_ptr(),
            )
        };
        let mlen = mlen as usize;
        if rc != 0 || mlen > MAX_PT || mlen > m.len() {
            return Err(Error::AuthenticationFailed);
        }
        m.truncate(mlen);
        Ok(m)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pke>> {
    Ok(Box::new(P))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;

    #[test]
    fn rejects_bad_lengths() {
        let p = new(&Params::new()).unwrap();
        let pk = PublicKey::from_vec(vec![0; PK], Len::fixed(PK)).unwrap();
        let mut rng = FixedEntropy::new(&[7u8; 64]);
        assert!(p.encrypt(&pk, &[], b"", &mut rng).is_err());
        assert!(p.encrypt(&pk, &[0u8; MAX_PT + 1], b"", &mut rng).is_err());
        assert!(p.encrypt(&pk, b"x", b"label", &mut rng).is_err());
        let sk = PrivateKey::from_bytes(&[0u8; SK], Len::fixed(SK)).unwrap();
        assert!(p.decrypt(&sk, &[0u8; 1], b"").is_err());
    }
}
