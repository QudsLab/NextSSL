//! Adapter: GNUnet's Elligator X25519 KEM (verbatim C, symbols renamed `nextssl__dhkem_x25519_elligator_sha256__*`) -> nextssl
//! `Kem`. Generated wiring, no crypto logic. The receiver key is an ordinary X25519 key pair; the encapsulation is the
//! 32-byte Elligator 2 representative. Encapsulation draws a variable amount of randomness (the upstream retries until
//! the ephemeral key has a representative), so there is no fixed-size `coins`.

use nextssl_core::{
    Ciphertext, EntropySource, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed,
    SharedSecret, Sizes, Zeroizing,
};

const N: usize = 32;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__dhkem_x25519_elligator_sha256__ns_public_key"]
        pub fn public_key(pk: *mut u8, sk: *const u8) -> c_int;
        #[link_name = "nextssl__dhkem_x25519_elligator_sha256__ns_encaps"]
        pub fn encaps(pk: *const u8, ct: *mut u8, ss: *mut u8) -> c_int;
        #[link_name = "nextssl__dhkem_x25519_elligator_sha256__ns_decaps"]
        pub fn decaps(sk: *const u8, ct: *const u8, ss: *mut u8) -> c_int;
        #[cfg(test)]
        #[link_name = "nextssl__dhkem_x25519_elligator_sha256__ns_direct_map"]
        pub fn direct_map(point: *mut u8, repr: *const u8);
        #[cfg(test)]
        #[link_name = "nextssl__dhkem_x25519_elligator_sha256__ns_inverse_map"]
        pub fn inverse_map(repr: *mut u8, point: *const u8) -> c_int;
        #[link_name = "nextssl__dhkem_x25519_elligator_sha256__ns_rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__dhkem_x25519_elligator_sha256__ns_rng_failed"]
        pub fn rng_failed() -> c_int;
    }

    /// Trampoline called by the C randomness hook; fills `out[..n]` from the active EntropySource.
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

/// Runs `f` (a C call) with `rng` installed as the source of the upstream's randomness.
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

/// The upstream keeps its field constants in mutable globals set on first use: every C call runs under this lock.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn check(what: &'static str, got: usize) -> Result<()> {
    if got != N {
        return Err(Error::InvalidLength {
            what,
            got,
            min: N,
            max: N,
        });
    }
    Ok(())
}

struct K;

impl Kem for K {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(N)),
            sk: Some(Len::fixed(N)),
            ct: Some(Len::fixed(N)),
            ss: Some(Len::fixed(N)),
            seed: Some(Len::fixed(N)),
            coins: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        let sk = seed.as_bytes();
        check("seed", sk.len())?;
        let mut pk = vec![0u8; N];
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: pk and sk are valid for 32 bytes.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::public_key(pk.as_mut_ptr(), sk.as_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("public key derivation failed"));
        }
        Ok((
            PublicKey::from_vec(pk, Len::fixed(N))?,
            PrivateKey::from_bytes(sk, Len::fixed(N))?,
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
        check("pk", pk.len())?;
        let mut ct = vec![0u8; N];
        let mut ss = Zeroizing::new(vec![0u8; N]);
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: pk/ct/ss are valid for 32 bytes.
        #[allow(unsafe_code)]
        let rc = with_rng(rng, || unsafe {
            ffi::encaps(pk.as_bytes().as_ptr(), ct.as_mut_ptr(), ss.as_mut_ptr())
        })?;
        if rc != 0 {
            return Err(Error::InvalidInput("invalid public key"));
        }
        Ok((
            Ciphertext::from_vec(ct, Len::fixed(N))?,
            SharedSecret::from_bytes(&ss, Len::fixed(N))?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        check("sk", sk.len())?;
        check("ct", ct.len())?;
        let mut ss = Zeroizing::new(vec![0u8; N]);
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: sk/ct/ss are valid for 32 bytes.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::decaps(
                sk.as_bytes().as_ptr(),
                ct.as_bytes().as_ptr(),
                ss.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput("invalid ciphertext"));
        }
        SharedSecret::from_bytes(&ss, Len::fixed(N))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(K))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hkdf::Hkdf;
    use nextssl_core::testing::FixedEntropy;
    use sha2::Sha256;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn entropy(seed: u64) -> FixedEntropy {
        FixedEntropy::new(
            &(0..65_536u64)
                .map(|i| {
                    let x = (i + seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    let x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    (x ^ (x >> 31)) as u8
                })
                .collect::<Vec<u8>>(),
        )
    }

    /// Elligator 2 vectors published in GNUnet's test_crypto_elligator.c (from github.com/Kleshni/Elligator-2).
    #[test]
    fn published_elligator_vectors() {
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let repr = hex("95a16019041dbefed9832048ede11928d90365f24a38aa7aef1b97e23954101b");
        let point = hex("794f05ba3e3a72958022468c88981e0be5782be1e1145ce2c3c6fde16ded5363");
        let mut out = [0u8; 32];
        // SAFETY: both buffers are 32 bytes.
        #[allow(unsafe_code)]
        unsafe {
            ffi::direct_map(out.as_mut_ptr(), repr.as_ptr())
        };
        assert_eq!(out.to_vec(), point);

        let point = hex("33951964003c940878063ccfd0348af42150ca16d2646f2c5856e8338377d800");
        let repr = hex("999b591b6697d074f266192277d554dec3c24c2ef6108101f63d94f7fff3a013");
        // SAFETY: both buffers are 32 bytes.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::inverse_map(out.as_mut_ptr(), point.as_ptr()) };
        assert_eq!(rc, 0);
        assert_eq!(out.to_vec(), repr);
    }

    /// RFC 9180 section 4.1 ExtractAndExpand with KEM id 0x0022, computed independently of the C code.
    fn rfc9180(dh: &[u8], enc: &[u8], pk_r: &[u8]) -> [u8; 32] {
        let suite: &[u8] = b"KEM\x00\x22";
        let ikm = [b"HPKE-v1".as_slice(), suite, b"eae_prk", dh].concat();
        let (prk, _) = Hkdf::<Sha256>::extract(None, &ikm);
        let info = [
            [0u8, 32].as_slice(),
            b"HPKE-v1",
            suite,
            b"shared_secret",
            enc,
            pk_r,
        ]
        .concat();
        let mut out = [0u8; 32];
        Hkdf::<Sha256>::from_prk(&prk)
            .unwrap()
            .expand(&info, &mut out)
            .unwrap();
        out
    }

    #[test]
    fn roundtrip_and_differential() {
        let k = new(&Params::new()).unwrap();
        for i in 0..24u64 {
            let mut rng = entropy(1 + i * 70_000);
            let (pk, sk) = k.keygen(&mut rng).unwrap();
            let (ct, ss) = k.encaps(&pk, &mut rng).unwrap();
            let ss2 = k.decaps(&sk, &ct).unwrap();
            assert_eq!(ss.as_bytes(), ss2.as_bytes());

            // Decode the representative, then redo X25519 and the key derivation with independent code.
            let mut point = [0u8; 32];
            let mut r: [u8; 32] = ct.as_bytes().try_into().unwrap();
            r[31] &= 63;
            {
                let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
                // SAFETY: both buffers are 32 bytes.
                #[allow(unsafe_code)]
                unsafe {
                    ffi::direct_map(point.as_mut_ptr(), r.as_ptr())
                };
            }
            let skb: [u8; 32] = sk.as_bytes().try_into().unwrap();
            let dh = x25519_dalek::x25519(skb, point);
            assert_eq!(
                rfc9180(&dh, ct.as_bytes(), pk.as_bytes()).as_slice(),
                ss.as_bytes()
            );
        }
    }

    #[test]
    fn rejects() {
        let k = new(&Params::new()).unwrap();
        let mut rng = entropy(9);
        let (pk, sk) = k.keygen(&mut rng).unwrap();
        for bad in [31, 33] {
            let pk2 = PublicKey::from_vec(vec![1; bad], Len::fixed(bad)).unwrap();
            assert!(k.encaps(&pk2, &mut rng).is_err());
            let ct = Ciphertext::from_vec(vec![1; bad], Len::fixed(bad)).unwrap();
            assert!(k.decaps(&sk, &ct).is_err());
        }
        // low-order public key and the representative of the point 0: X25519 gives the all-zero value
        let zero_pk = PublicKey::from_vec(vec![0; N], Len::fixed(N)).unwrap();
        assert!(k.encaps(&zero_pk, &mut rng).is_err());
        let zero_ct = Ciphertext::from_vec(vec![0; N], Len::fixed(N)).unwrap();
        assert!(k.decaps(&sk, &zero_ct).is_err());
        // a changed encapsulation gives another secret or is rejected
        let (ct, ss) = k.encaps(&pk, &mut rng).unwrap();
        let mut t = ct.as_bytes().to_vec();
        t[0] ^= 1;
        let t = Ciphertext::from_vec(t, Len::fixed(N)).unwrap();
        assert!(k
            .decaps(&sk, &t)
            .map_or(true, |s| s.as_bytes() != ss.as_bytes()));
    }
}
