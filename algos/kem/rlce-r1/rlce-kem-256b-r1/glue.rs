//! Adapter: PQClean `rlce RLCE_KEM_256B round 1 (RLCE_KEM_256B)` (verbatim C, symbols renamed `nextssl__rlce_kem_256b_r1__*`) -> nextssl `Kem`.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Randomness comes only from the
//! caller's EntropySource; there is no deterministic seed (`seed = 0`, `coins = 0`).
//! Encapsulation: upstream kem.c encrypts the bytes already in `ss` (it reads the output buffer as the
//! message), so the glue fills `ss` with fresh bytes from the EntropySource first; otherwise every shared
//! secret would be the buffer's initial content. Decapsulation: RLCE has no implicit rejection; kem.c
//! returns a negative code and leaves `ss` unwritten when decryption fails, which is an explicit error.

use nextssl_core::{
    Ciphertext, EntropySource, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed,
    SharedSecret, Sizes, Zeroizing,
};

const PK: usize = 1232001;
const SK: usize = 1773271;
const CT: usize = 2640;
const SS: usize = 64;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__rlce_kem_256b_r1__crypto_kem_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__rlce_kem_256b_r1__crypto_kem_enc"]
        pub fn enc(ct: *mut u8, ss: *mut u8, pk: *const u8) -> c_int;
        #[link_name = "nextssl__rlce_kem_256b_r1__crypto_kem_dec"]
        pub fn dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> c_int;
        #[link_name = "nextssl__rlce_kem_256b_r1__rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__rlce_kem_256b_r1__rng_failed"]
        pub fn rng_failed() -> c_int;
        #[link_name = "nextssl__rlce_kem_256b_r1__GF_init_logexp_table"]
        pub fn gf_init_logexp_table(m: c_int) -> c_int;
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
        gf_tables()?;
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
        gf_tables()?;
        if pk.len() != PK {
            return Err(len_err("pk", pk.len(), PK, PK));
        }
        let mut ct = vec![0u8; CT];
        let mut ss = Zeroizing::new(vec![0u8; SS]);
        // The shared secret is chosen by the encapsulator: kem.c encrypts the content of `ss`.
        rng.fill(&mut ss[..])?;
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
        gf_tables()?;
        if sk.len() != SK {
            return Err(len_err("sk", sk.len(), SK, SK));
        }
        if ct.len() != CT {
            return Err(len_err("ct", ct.len(), CT, CT));
        }
        let mut ss = Zeroizing::new(vec![0u8; SS]);
        // SAFETY: ss/ct/sk are valid for SS/CT/SK bytes (lengths checked above).
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::dec(
                ss.as_mut_ptr(),
                ct.as_bytes().as_ptr(),
                sk.as_bytes().as_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("decapsulation failed"));
        }
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// The upstream builds its GF(2^m) log/exp tables lazily, inside some operations only: a decapsulation in a
/// process that has not run keygen or encaps read a NULL table (AddressSanitizer: access violation in
/// GF_mulAinv, decrypting the published KAT), and two threads doing their first call at once would race on the
/// global tables. They are built here once, under a `Once`, before any call into the C code (RLCE uses
/// GF(2^10) and GF(2^11)).
#[allow(unsafe_code)]
fn gf_tables() -> Result<()> {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    // SAFETY: GF_init_logexp_table only allocates and fills the static tables for `m`; the OnceLock makes this the
    // only call that can run before the tables exist, so no other thread reads them meanwhile.
    let ok = *ONCE.get_or_init(|| unsafe {
        ffi::gf_init_logexp_table(10) == 0 && ffi::gf_init_logexp_table(11) == 0
    });
    if ok {
        Ok(())
    } else {
        Err(Error::Backend("GF table allocation failed"))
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

    /// Light test (the full round trip is a deep test, run with --ignored): instantiates the
    /// algorithm, reads its sizes and checks that a wrong-length input is rejected before any
    /// C code runs.
    #[test]
    fn light_sizes_and_length_checks() {
        use nextssl_core::{Ciphertext, Error, Len, PrivateKey};
        let k = new(&nextssl_core::Params::new()).unwrap();
        let s = k.sizes();
        let sk_len = s.sk.expect("sk size");
        let sk = PrivateKey::from_vec(vec![0; sk_len.max()], sk_len).unwrap();
        let n = s.ct.expect("ct size").max() + 1;
        let ct = Ciphertext::from_vec(vec![0; n], Len::fixed(n)).unwrap();
        assert!(matches!(
            k.decaps(&sk, &ct),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    #[ignore = "deep test (~12 s in CI): run with --ignored"]
    fn roundtrip_and_lengths() {
        let k = new(&Params::new()).unwrap();
        let mut rng = FixedEntropy::new(
            &(0..8192u64)
                .map(|i| {
                    let x = (i + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    let x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    let x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    (x ^ (x >> 31)) as u8
                })
                .collect::<Vec<u8>>(),
        );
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
