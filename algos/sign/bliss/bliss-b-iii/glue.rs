//! Adapter: strongSwan BLISS (verbatim C, symbols renamed `nextssl__bliss_b_iii__*`) -> nextssl `Sign`. No crypto logic.
//! Randomness comes only from the caller's EntropySource; there is no deterministic seed and no context string.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

const PK: usize = 1024;
const SK: usize = 2048;
const SIG_MAX: usize = 4096;
/// strongSwan's parameter set number and its `use_bliss_b` setting.
const SET: i32 = 7;
const BLISS_B: i32 = 1;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__bliss_b_iii__nextssl_bliss_context"]
        pub fn context(f: Option<FillFn>, ctx: *mut c_void, use_bliss_b: c_int);
        #[link_name = "nextssl__bliss_b_iii__nextssl_bliss_rng_failed"]
        pub fn rng_failed() -> c_int;
        #[link_name = "nextssl__bliss_b_iii__nextssl_bliss_keygen"]
        pub fn keygen(id: c_int, pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__bliss_b_iii__nextssl_bliss_sign"]
        pub fn sign(
            id: c_int,
            sk: *const u8,
            msg: *const u8,
            msg_len: usize,
            sig: *mut u8,
            cap: usize,
        ) -> c_int;
        #[link_name = "nextssl__bliss_b_iii__nextssl_bliss_verify"]
        pub fn verify(
            id: c_int,
            pk: *const u8,
            msg: *const u8,
            msg_len: usize,
            sig: *const u8,
            sig_len: usize,
        ) -> c_int;
    }

    /// Trampoline called by the C RNG; fills `out[..n]` from the active EntropySource.
    ///
    /// # Safety
    /// `ctx` must be the `*mut &mut dyn EntropySource` installed by `with_rng` and `out` must be
    /// valid for `n` writable bytes.
    pub unsafe extern "C" fn fill_cb(ctx: *mut c_void, out: *mut u8, n: usize) -> c_int {
        // SAFETY: ctx is the live `&mut &mut dyn EntropySource` set by `with_rng` on this thread
        // for the duration of the C call; `out` is valid for `n` bytes per the C contract.
        let rng = unsafe { &mut *(ctx as *mut &mut dyn nextssl_core::EntropySource) };
        let buf = unsafe { core::slice::from_raw_parts_mut(out, n) };
        match rng.fill(buf) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    }
}

/// Runs `f` (a C call) with `rng` installed as the upstream's random source.
#[allow(unsafe_code)]
fn with_rng<T>(rng: &mut dyn EntropySource, f: impl FnOnce() -> T) -> Result<T> {
    struct Scope;
    impl Drop for Scope {
        fn drop(&mut self) {
            // SAFETY: clears the thread-local callback installed below.
            unsafe { ffi::context(None, core::ptr::null_mut(), BLISS_B) }
        }
    }
    let mut r: &mut dyn EntropySource = rng;
    let ctx = (&mut r as *mut &mut dyn EntropySource).cast::<core::ffi::c_void>();
    // SAFETY: `ctx` outlives the scope; the callback matches FillFn.
    unsafe { ffi::context(Some(ffi::fill_cb), ctx, BLISS_B) };
    let _scope = Scope;
    let v = f();
    // SAFETY: reads a thread-local flag.
    if unsafe { ffi::rng_failed() } != 0 {
        return Err(Error::EntropyFailure("entropy source failed during C call"));
    }
    Ok(v)
}

/// The NTT tables and settings are shared statics: one C call at a time.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn no_ctx(ctx: &[u8]) -> Result<()> {
    if ctx.is_empty() {
        Ok(())
    } else {
        Err(Error::InvalidInput("this algorithm has no context string"))
    }
}

struct S;

impl Sign for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            sig: Some(Len::range(1, SIG_MAX)),
            seed: Some(Len::fixed(0)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    #[allow(unsafe_code)]
    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut pk = vec![0u8; PK];
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        // SAFETY: pk and sk have exactly the PK and SK bytes the C function writes.
        let rc = with_rng(rng, || unsafe {
            ffi::keygen(SET, pk.as_mut_ptr(), sk.as_mut_ptr())
        })?;
        if rc != 1 {
            return Err(Error::Backend("key generation failed"));
        }
        Ok((
            PublicKey::from_vec(pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    #[allow(unsafe_code)]
    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        no_ctx(ctx)?;
        nextssl_core::check_len("sk", sk.len(), SK, SK)?;
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut sig = vec![0u8; SIG_MAX];
        // SAFETY: sk is SK bytes, msg is valid for its length, sig for SIG_MAX bytes.
        let n = with_rng(rng, || unsafe {
            ffi::sign(
                SET,
                sk.as_bytes().as_ptr(),
                msg.as_ptr(),
                msg.len(),
                sig.as_mut_ptr(),
                SIG_MAX,
            )
        })?;
        match usize::try_from(n) {
            Ok(n) if (1..=SIG_MAX).contains(&n) => {
                sig.truncate(n);
                Signature::from_vec(sig, Len::range(1, SIG_MAX))
            }
            Ok(_) => Err(Error::Backend("signing failed")),
            Err(_) => Err(Error::InvalidInput("malformed private key")),
        }
    }

    #[allow(unsafe_code)]
    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        no_ctx(ctx)?;
        nextssl_core::check_len("pk", pk.len(), PK, PK)?;
        nextssl_core::check_len("sig", sig.len(), 1, SIG_MAX)?;
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: pk is PK bytes; msg and sig are valid for their lengths.
        let rc = unsafe {
            ffi::verify(
                SET,
                pk.as_bytes().as_ptr(),
                msg.as_ptr(),
                msg.len(),
                sig.as_bytes().as_ptr(),
                sig.len(),
            )
        };
        match rc {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::InvalidInput("malformed public key")),
        }
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::StreamEntropy;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn public(b: &[u8]) -> PublicKey {
        PublicKey::from_vec(b.to_vec(), Len::fixed(PK)).unwrap()
    }

    fn signature(b: &[u8]) -> Signature {
        Signature::from_vec(b.to_vec(), Len::range(1, SIG_MAX)).unwrap()
    }

    #[test]
    fn sign_and_verify() {
        let mut rng = StreamEntropy::new(1 << 24);
        let (pk, sk) = S.keygen(&mut rng).unwrap();
        let (other, _) = S.keygen(&mut rng).unwrap();
        for msg in [&b""[..], b"abc"] {
            let sig = S.sign(&sk, msg, b"", &mut rng).unwrap();
            assert!(S.verify(&pk, msg, b"", &sig).unwrap());
            assert!(!S.verify(&pk, b"abd", b"", &sig).unwrap());
            assert!(!S.verify(&other, msg, b"", &sig).unwrap());
            for i in (0..sig.len()).step_by(17) {
                let mut bad = sig.as_bytes().to_vec();
                bad[i] ^= 1;
                assert!(!S.verify(&pk, msg, b"", &signature(&bad)).unwrap(), "{i}");
            }
            let mut long = sig.as_bytes().to_vec();
            long.push(0);
            assert!(!S.verify(&pk, msg, b"", &signature(&long)).unwrap());
            let short = &sig.as_bytes()[..sig.len() / 2];
            assert!(!S.verify(&pk, msg, b"", &signature(short)).unwrap());
        }
        assert!(S.sign(&sk, b"m", b"ctx", &mut rng).is_err());
        assert!(S
            .verify(&public(&[0xff; PK]), b"m", b"", &signature(&[1]))
            .is_err());
        let bad = PrivateKey::from_bytes(&[0u8; SK], Len::fixed(SK)).unwrap();
        assert!(S.sign(&bad, b"m", b"", &mut rng).is_err());
    }

    /// Own reference vectors (made by this crate, not published ones).
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let [pk, msg, sig] = ["pk_hex", "msg_hex", "sig_hex"].map(|k| unhex(&v[k]));
            assert!(S.verify(&public(&pk), &msg, b"", &signature(&sig)).unwrap());
        }
    }

    #[test]
    #[ignore = "prints the vectors of kat/kat.json"]
    fn print_vectors() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let mut rng = StreamEntropy::new(1 << 24);
        let (pk, sk) = S.keygen(&mut rng).unwrap();
        let sig = S.sign(&sk, b"abc", b"", &mut rng).unwrap();
        println!("VEC {} 616263 {}", hex(pk.as_bytes()), hex(sig.as_bytes()));
    }
}
