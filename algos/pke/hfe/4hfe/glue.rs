//! Adapter: SUPERCOP `4hfe` (HFE encryption, Salsa20 and SHA-256 for messages of 64 bytes or more; verbatim C++,
//! symbols renamed `nextssl__4hfe__*`) -> nextssl `Pke`. Glue only, no crypto logic. BROKEN parameter family: root API only.
//! No label. Messages shorter than 64 bytes are encrypted without an integrity check (the upstream's design): a
//! modified ciphertext can decrypt to a different message.

extern crate nextssl_ossl_min as _;
use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};

const PK: usize = 23040;
const SK: usize = 8480;
const ENC: usize = 68;
const SHORT: usize = 64;
/// Bytes a long ciphertext has beyond its plaintext.
const EXTRA: usize = 68;
const PT_MAX: usize = 4096;
const CT_MAX: usize = PT_MAX + EXTRA;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulonglong, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__4hfe__crypto_encrypt_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__4hfe__crypto_encrypt"]
        pub fn encrypt(
            c: *mut u8,
            clen: *mut c_ulonglong,
            m: *const u8,
            mlen: c_ulonglong,
            pk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__4hfe__decrypt"]
        pub fn decrypt(
            m: *mut u8,
            mlen: *mut c_ulonglong,
            c: *const u8,
            clen: c_ulonglong,
            sk: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__4hfe__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__4hfe__rng_failed"]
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

/// The upstream keeps mutable static tables: every C call runs under this lock.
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

struct Impl;

impl Pke for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ct: Some(Len::range(ENC, CT_MAX)),
            out: Some(Len::range(1, PT_MAX)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut pk = vec![0u8; PK];
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        // SAFETY: pk and sk have the sizes of the upstream API.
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

    #[allow(unsafe_code)]
    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        Len::fixed(PK).check("pk", pk.len())?;
        Len::range(1, PT_MAX).check("plaintext", pt.len())?;
        Len::fixed(0).check("label (unsupported)", label.len())?;
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut ct = vec![0u8; pt.len() + EXTRA];
        let mut clen = 0;
        // The upstream reads all 64 bytes of a short message whatever its length (and copies the tail into the
        // ciphertext): a zero-padded copy keeps the read in bounds and makes the padding canonical.
        let mut padded = Zeroizing::new([0u8; SHORT]);
        let src: &[u8] = if pt.len() < SHORT {
            padded[..pt.len()].copy_from_slice(pt);
            &padded[..]
        } else {
            pt
        };
        // SAFETY: ct has room for the longest ciphertext of this plaintext (pt.len() + EXTRA >= ENC); src has at
        // least min(pt.len(), 64) bytes, all read by the upstream; pk is read for its length.
        let rc = with_rng(rng, || unsafe {
            ffi::encrypt(
                ct.as_mut_ptr(),
                &mut clen,
                src.as_ptr(),
                pt.len() as core::ffi::c_ulonglong,
                pk.as_bytes().as_ptr(),
            )
        })?;
        let want = if pt.len() < SHORT {
            ENC
        } else {
            pt.len() + EXTRA
        };
        if rc != 0 || clen != want as core::ffi::c_ulonglong {
            return Err(Error::Backend("encryption failed"));
        }
        ct.truncate(want);
        Ok(ct)
    }

    #[allow(unsafe_code)]
    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::range(ENC, CT_MAX).check("ciphertext", ct.len())?;
        Len::fixed(0).check("label (unsupported)", label.len())?;
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut m = Zeroizing::new(vec![0u8; ct.len() + SHORT]);
        let mut mlen = 0;
        // SAFETY: m has more room than any plaintext of this ciphertext; ct and sk are read for their lengths.
        let rc = unsafe {
            ffi::decrypt(
                m.as_mut_ptr(),
                &mut mlen,
                ct.as_ptr(),
                ct.len() as core::ffi::c_ulonglong,
                sk.as_bytes().as_ptr(),
            )
        };
        let n = usize::try_from(mlen).unwrap_or(usize::MAX);
        if rc != 0 || n == 0 || n > m.len() || n > PT_MAX {
            return Err(Error::AuthenticationFailed);
        }
        // A short message has no integrity check upstream, but its padding is always zero: bytes 27..67 of the
        // ciphertext carry message bytes 24..64 verbatim. A non-zero byte past the message end is a modified
        // ciphertext, refused here (the HFE-mapped part, bytes 0..27, changes the whole plaintext when modified).
        if ct.len() == ENC && n < SHORT && ct[3 + n.max(24)..ENC - 1].iter().any(|&b| b != 0) {
            return Err(Error::AuthenticationFailed);
        }
        m.truncate(n);
        Ok(m)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pke>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;

    /// Entropy for key generation and encryption: any long fixed stream is enough for a round trip.
    fn rng() -> FixedEntropy {
        let b: Vec<u8> = (0..4_000_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        FixedEntropy::new(&b)
    }

    #[test]
    fn round_trip_short_and_long() {
        let p = new(&Params::default()).unwrap();
        let (pk, sk) = p.keygen(&mut rng()).unwrap();
        for len in [1usize, 16, 63, 64, 100] {
            let pt = vec![0x42u8; len];
            let ct = p.encrypt(&pk, &pt, &[], &mut rng()).unwrap();
            assert_eq!(&p.decrypt(&sk, &ct, &[]).unwrap()[..], &pt[..], "len {len}");
            let mut bad = ct.clone();
            let mid = bad.len() / 2;
            bad[mid] ^= 1;
            assert!(
                p.decrypt(&sk, &bad, &[])
                    .map_or(true, |got| got[..] != pt[..]),
                "len {len}: modified ciphertext decrypted to the original"
            );
        }
    }
}
