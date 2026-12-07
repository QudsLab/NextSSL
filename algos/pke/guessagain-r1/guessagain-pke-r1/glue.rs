//! Adapter: NIST `guessagain GuessAgain round 1 (.)` (verbatim C, symbols renamed `nextssl__guessagain_pke_r1__*`) -> nextssl `Pke`.
//! Generated wiring, no crypto logic. Randomness comes only from the caller's EntropySource. The
//! ciphertext is exactly CT_PER_BYTE bytes per plaintext byte; plaintexts are 1..=PT_MAX bytes (PT_MAX is
//! the NIST KAT generator's maximum message length), ciphertexts whole CT_PER_BYTE blocks, and the
//! label must be empty (the scheme has no label input), a non-empty label is an error, never ignored.
//! Every decryption failure is the one `AuthenticationFailed`.
//!
//! Each encryption first builds the sender's private library of random walks in memory (see
//! upstream.patches): 2 x 524288 walks of 120000 and 2000 steps, about 8.0e9 bytes from the entropy
//! source, so one encryption takes minutes. The library lives in upstream globals, so encryptions run
//! one at a time.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};

const PK: usize = 4000;
const SK: usize = 2000;
/// Ciphertext bytes per plaintext byte: 8 bits x ITERATIONS (2000) x one 2-byte (point, label) pair.
/// encrypt.c writes exactly mlen * CT_PER_BYTE bytes; api.h's CRYPTO_BYTES (9216000) is not a bound
/// on that (a 289-byte plaintext already needs more than mlen + CRYPTO_BYTES).
const CT_PER_BYTE: usize = 8 * 2000 * 2;
const PT_MAX: usize = 3300;

/// crypto_encrypt allocates, fills and frees the library through upstream globals: one call at a time.
static ENCRYPT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__guessagain_pke_r1__crypto_encrypt_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__guessagain_pke_r1__crypto_encrypt"]
        pub fn encrypt(
            c: *mut u8,
            clen: *mut core::ffi::c_ulonglong,
            m: *const u8,
            mlen: core::ffi::c_ulonglong,
            pk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__guessagain_pke_r1__crypto_encrypt_open"]
        pub fn decrypt(
            m: *mut u8,
            mlen: *mut core::ffi::c_ulonglong,
            c: *const u8,
            clen: core::ffi::c_ulonglong,
            sk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__guessagain_pke_r1__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__guessagain_pke_r1__rng_failed"]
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
            ct: Some(Len::range(CT_PER_BYTE, PT_MAX * CT_PER_BYTE)),
            out: Some(Len::range(1, PT_MAX)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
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

    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        if !label.is_empty() {
            return Err(Error::InvalidInput("this algorithm has no label input"));
        }
        if pk.len() != PK {
            return Err(len_err("pk", pk.len(), PK, PK));
        }
        // An empty plaintext would give an empty ciphertext, which decrypt cannot tell from no input.
        if pt.is_empty() || pt.len() > PT_MAX {
            return Err(len_err("plaintext", pt.len(), 1, PT_MAX));
        }
        let mut ct = vec![0u8; pt.len() * CT_PER_BYTE];
        let mut clen: core::ffi::c_ulonglong = 0;
        let _guard = ENCRYPT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: ct has room for pt.len() * CT_PER_BYTE bytes, exactly what crypto_encrypt writes;
        // pt/pk are valid for their lengths (pk length checked above).
        #[allow(unsafe_code)]
        let rc = with_rng(rng, || unsafe {
            ffi::encrypt(
                ct.as_mut_ptr(),
                &mut clen,
                pt.as_ptr(),
                pt.len() as core::ffi::c_ulonglong,
                pk.as_bytes().as_ptr(),
            )
        })?;
        let clen = clen as usize;
        if rc != 0 || clen != ct.len() {
            return Err(Error::Backend("encryption failed"));
        }
        ct.truncate(clen);
        Ok(ct)
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !label.is_empty() {
            return Err(Error::InvalidInput("this algorithm has no label input"));
        }
        if sk.len() != SK {
            return Err(len_err("sk", sk.len(), SK, SK));
        }
        // crypto_encrypt_open reads whole CT_PER_BYTE blocks: any other length would read past ct.
        if ct.is_empty() || ct.len() > PT_MAX * CT_PER_BYTE || ct.len() % CT_PER_BYTE != 0 {
            return Err(len_err(
                "ciphertext",
                ct.len(),
                CT_PER_BYTE,
                PT_MAX * CT_PER_BYTE,
            ));
        }
        // The plaintext is never longer than the ciphertext in the NIST layout.
        let mut m = Zeroizing::new(vec![0u8; ct.len()]);
        let mut mlen: core::ffi::c_ulonglong = 0;
        // SAFETY: m is valid for ct.len() bytes (the plaintext cannot exceed the ciphertext); ct/sk are valid
        // for their lengths (sk length checked above).
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::decrypt(
                m.as_mut_ptr(),
                &mut mlen,
                ct.as_ptr(),
                ct.len() as core::ffi::c_ulonglong,
                sk.as_bytes().as_ptr(),
            )
        };
        let mlen = mlen as usize;
        if rc != 0 || mlen > m.len() {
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
    use nextssl_core::testing::StreamEntropy;

    /// Light test (the full round trip is a deep test, run with --ignored): instantiates the
    /// algorithm, reads its sizes and checks that a wrong-length input is rejected before any
    /// C code runs.
    #[test]
    fn light_sizes_and_length_checks() {
        use nextssl_core::{Error, PrivateKey};
        let p = new(&nextssl_core::Params::new()).unwrap();
        let s = p.sizes();
        let sk_len = s.sk.expect("sk size");
        let sk = PrivateKey::from_vec(vec![0; sk_len.max()], sk_len).unwrap();
        let n = s.ct.expect("ct size").max() + 1;
        assert!(matches!(
            p.decrypt(&sk, &vec![0; n], b""),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    #[ignore = "deep test (~600 s in CI): run with --ignored"]
    fn roundtrip_and_lengths() {
        let p = new(&Params::new()).unwrap();
        // One encryption draws about 8.0e9 bytes (the in-memory random-walk library).
        let mut rng = StreamEntropy::new(usize::MAX);
        let (pk, sk) = p.keygen(&mut rng).unwrap();
        let ct = p.encrypt(&pk, &[0x42u8; 16], b"", &mut rng).unwrap();
        assert_eq!(&p.decrypt(&sk, &ct, b"").unwrap()[..], &[0x42u8; 16][..]);
        assert!(p.encrypt(&pk, &[1u8; 16], b"label", &mut rng).is_err());
        assert!(p.encrypt(&pk, &[1u8; PT_MAX + 1], b"", &mut rng).is_err());
        assert_eq!(ct.len(), 16 * CT_PER_BYTE);
        assert!(p.encrypt(&pk, &[], b"", &mut rng).is_err());
        assert!(p.decrypt(&sk, &[0u8; 3], b"").is_err());
        assert!(p.decrypt(&sk, &ct[..CT_PER_BYTE + 1], b"").is_err());
    }
}
