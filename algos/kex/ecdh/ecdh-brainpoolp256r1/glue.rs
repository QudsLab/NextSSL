//! Adapter: libecc ECC CDH (NIST SP 800-56A Rev. 3 section 5.7.1.2, `src/ecdh/ecccdh.c`) over `BRAINPOOLP256R1`
//! (verbatim C, symbols renamed `nextssl__libecc_ecdh_brainpoolp256r1__*`) -> nextssl `Kex`.
//! Glue only, no crypto logic. Randomness (key generation) comes solely from the caller's EntropySource through a
//! per-thread callback; libecc's own OS-random source is not compiled.
//! Key formats: sk = the private scalar (big-endian, exactly 32 bytes; `keypair_from_seed` takes it as the seed and
//! rejects 0 and values >= the group order); pk = the SEC 1 uncompressed point `04 || x || y` (65 bytes; compressed
//! and hybrid encodings are errors; the point must lie on the curve); ss = the raw x-coordinate (32 bytes, not hashed).
//! Cofactor is 1 for this curve, so cofactor and cofactorless ECDH coincide. The shared-secret call uses libecc's
//! coordinate blinding with a fixed non-secret byte stream (the Kex contract has no entropy argument).

use nextssl_core::{
    EntropySource, Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret,
    Sizes, Zeroizing,
};

const SK: usize = 32;
const SS: usize = 32;
const PK: usize = 1 + 2 * SS;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_uint, c_void};

    pub type FillFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;

    extern "C" {
        #[link_name = "nextssl__libecc_ecdh_brainpoolp256r1__shim_rng_set"]
        pub fn rng_set(f: Option<FillFn>, ctx: *mut c_void);
        #[link_name = "nextssl__libecc_ecdh_brainpoolp256r1__shim_rng_failed"]
        pub fn rng_failed() -> c_int;
        #[link_name = "nextssl__libecc_ecdh_brainpoolp256r1__shim_sizes"]
        pub fn sizes(sk: *mut c_uint, pk: *mut c_uint, ss: *mut c_uint) -> c_int;
        #[link_name = "nextssl__libecc_ecdh_brainpoolp256r1__shim_keygen"]
        pub fn keygen(sk: *mut u8, pk: *mut u8) -> c_int;
        #[link_name = "nextssl__libecc_ecdh_brainpoolp256r1__shim_pk_from_sk"]
        pub fn pk_from_sk(sk: *const u8, pk: *mut u8) -> c_int;
        #[link_name = "nextssl__libecc_ecdh_brainpoolp256r1__shim_agree"]
        pub fn agree(sk: *const u8, peer_pk: *const u8, ss: *mut u8) -> c_int;
    }

    /// Trampoline called by the C `get_random`; fills `out[..n]` from the active EntropySource.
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

/// Runs `f` (a C call) with `rng` installed as the source of libecc's `get_random`.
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

fn len_err(what: &'static str, got: usize, want: usize) -> Error {
    Error::InvalidLength {
        what,
        got,
        min: want,
        max: want,
    }
}

struct Ecdh;

/// Asks the C side for its sizes; they must equal the constants above (checked once per instance).
#[allow(unsafe_code)]
fn probe() -> Result<()> {
    let (mut a, mut b, mut c) = (0u32, 0u32, 0u32);
    // SAFETY: three valid out-pointers.
    let rc = unsafe { ffi::sizes(&mut a, &mut b, &mut c) };
    if rc != 0 || a as usize != SK || b as usize != PK - 1 || c as usize != SS {
        return Err(Error::Backend(
            "libecc size query disagrees with the metadata",
        ));
    }
    Ok(())
}

impl Kex for Ecdh {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ss: Some(Len::fixed(SS)),
            seed: Some(Len::fixed(SK)),
            ..Sizes::NONE
        }
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        if seed.len() != SK {
            return Err(len_err("seed", seed.len(), SK));
        }
        let mut xy = [0u8; PK - 1];
        // SAFETY: seed is valid for SK bytes (checked), xy for PK - 1 bytes (the shim's own size query, checked in probe()).
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::pk_from_sk(seed.as_bytes().as_ptr(), xy.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::InvalidInput(
                "seed is not a valid private scalar (must satisfy 0 < d < group order)",
            ));
        }
        let mut pk = Vec::with_capacity(PK);
        pk.push(0x04);
        pk.extend_from_slice(&xy);
        Ok((
            PublicKey::from_vec(pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(seed.as_bytes(), Len::fixed(SK))?,
        ))
    }

    fn keypair(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let mut xy = [0u8; PK - 1];
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        // SAFETY: sk/xy are valid for the sizes the shim itself reports (checked in probe()).
        #[allow(unsafe_code)]
        let rc = with_rng(rng, || unsafe {
            ffi::keygen(sk.as_mut_ptr(), xy.as_mut_ptr())
        })?;
        if rc != 0 {
            return Err(Error::Backend("key generation failed"));
        }
        let mut pk = Vec::with_capacity(PK);
        pk.push(0x04);
        pk.extend_from_slice(&xy);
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
        if peer_pk.as_bytes()[0] != 0x04 {
            return Err(Error::InvalidInput(
                "public key must be an uncompressed SEC 1 point (04 || x || y)",
            ));
        }
        let mut ss = Zeroizing::new(vec![0u8; SS]);
        // SAFETY: sk valid for SK bytes and peer_pk[1..] for PK - 1 bytes (both checked), ss for SS bytes (shim's size query).
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::agree(
                sk.as_bytes().as_ptr(),
                peer_pk.as_bytes()[1..].as_ptr(),
                ss.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput(
                "invalid private scalar or peer public key (not a point on the curve, or the point at infinity)",
            ));
        }
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kex>> {
    probe()?;
    Ok(Box::new(Ecdh))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    use serde_json::Value as J;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hx(v: &J, k: &str) -> Vec<u8> {
        unhex(v[k].as_str().unwrap_or_else(|| panic!("missing {k}")))
    }
    fn any() -> Len {
        Len::range(0, usize::MAX)
    }
    fn pk(b: &[u8]) -> PublicKey {
        PublicKey::from_bytes(b, any()).unwrap()
    }
    fn sk(b: &[u8]) -> PrivateKey {
        PrivateKey::from_bytes(b, any()).unwrap()
    }
    fn nxseed(b: &[u8]) -> Seed {
        Seed::from_bytes(b, any()).unwrap()
    }
    fn alg() -> Box<dyn Kex> {
        new(&Params::new()).unwrap()
    }
    /// Test private keys may carry a sign byte or be shorter than the order: normalise to SK bytes.
    fn scalar(b: &[u8]) -> Vec<u8> {
        let mut b = b;
        while b.len() > SK && b[0] == 0 {
            b = &b[1..];
        }
        let mut out = vec![0u8; SK.saturating_sub(b.len())];
        out.extend_from_slice(b);
        out
    }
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
    fn sizes_match_metadata() {
        let s = alg().sizes();
        assert_eq!(s.pk, Some(Len::fixed(PK)));
        assert_eq!(s.sk, Some(Len::fixed(SK)));
        assert_eq!(s.ss, Some(Len::fixed(SS)));
        assert_eq!(s.seed, Some(Len::fixed(SK)));
    }

    #[test]
    fn agreement_and_random_keys() {
        let a = alg();
        let (pa, sa) = a.keypair_from_seed(&nxseed(&[0x11u8; SK])).unwrap();
        let (pb, sb) = a.keypair_from_seed(&nxseed(&[0x22u8; SK])).unwrap();
        assert_eq!(pa.len(), PK);
        assert_eq!(pa.as_bytes()[0], 0x04);
        assert_eq!(sa.len(), SK);
        let s1 = a.agree(&sa, &pb).unwrap();
        let s2 = a.agree(&sb, &pa).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), SS);
        let mut rng = entropy();
        let (pr, sr) = a.keypair(&mut rng).unwrap();
        let (ps, ss) = a.keypair(&mut rng).unwrap();
        assert_eq!(a.agree(&sr, &ps).unwrap(), a.agree(&ss, &pr).unwrap());
        let mut dry = FixedEntropy::new(&[]);
        assert!(a.keypair(&mut dry).is_err());
    }

    #[test]
    fn validation() {
        let a = alg();
        let (pa, sa) = a.keypair_from_seed(&nxseed(&[0x11u8; SK])).unwrap();
        let bad_len = |r: Result<()>| matches!(r, Err(Error::InvalidLength { .. }));
        let bad_in = |r: Result<()>| matches!(r, Err(Error::InvalidInput(_)));
        assert!(bad_len(
            a.keypair_from_seed(&nxseed(&[1u8; SK - 1])).map(|_| ())
        ));
        assert!(bad_len(
            a.keypair_from_seed(&nxseed(&[1u8; SK + 1])).map(|_| ())
        ));
        assert!(bad_in(a.keypair_from_seed(&nxseed(&[0u8; SK])).map(|_| ())));
        assert!(bad_in(
            a.keypair_from_seed(&nxseed(&[0xFFu8; SK])).map(|_| ())
        ));
        assert!(bad_len(a.agree(&sk(&[1u8; SK - 1]), &pa).map(|_| ())));
        assert!(bad_len(a.agree(&sa, &pk(&pa.as_bytes()[1..])).map(|_| ())));
        assert!(bad_in(a.agree(&sk(&[0u8; SK]), &pa).map(|_| ())));
        let mut off = pa.as_bytes().to_vec();
        off[PK - 1] ^= 1;
        assert!(bad_in(a.agree(&sa, &pk(&off)).map(|_| ())));
        let mut tag = pa.as_bytes().to_vec();
        tag[0] = 6;
        assert!(bad_in(a.agree(&sa, &pk(&tag)).map(|_| ())));
        let mut zero = vec![0u8; PK];
        zero[0] = 4;
        assert!(bad_in(a.agree(&sa, &pk(&zero)).map(|_| ())));
    }

    /// The point inside a Wycheproof `asn` public key (X.509 SubjectPublicKeyInfo with the named-curve OID of
    /// this curve), or None when the DER is malformed, names another curve or carries explicit parameters.
    fn spki_point(der: &[u8]) -> Option<Vec<u8>> {
        fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
            let (&tag, rest) = b.split_first()?;
            let (&l0, rest) = rest.split_first()?;
            let (len, rest) = if l0 < 0x80 {
                (l0 as usize, rest)
            } else if l0 == 0x81 {
                let (&l1, rest) = rest.split_first()?;
                (l1 as usize, rest)
            } else if l0 == 0x82 {
                if rest.len() < 2 {
                    return None;
                }
                (((rest[0] as usize) << 8) | rest[1] as usize, &rest[2..])
            } else {
                return None;
            };
            if rest.len() < len {
                return None;
            }
            Some((tag, &rest[..len], &rest[len..]))
        }
        let (t, body, tail) = tlv(der)?;
        if t != 0x30 || !tail.is_empty() {
            return None;
        }
        let (t, alg, rest) = tlv(body)?;
        if t != 0x30 {
            return None;
        }
        let (t, oid1, alg_rest) = tlv(alg)?;
        let (t2, oid2, alg_end) = tlv(alg_rest)?;
        if t != 0x06 || t2 != 0x06 || !alg_end.is_empty() {
            return None;
        }
        if oid1 != [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] || oid2 != unhex("2b2403030208010107")
        {
            return None;
        }
        let (t, bits, end) = tlv(rest)?;
        if t != 0x03 || !end.is_empty() || bits.first() != Some(&0) {
            return None;
        }
        Some(bits[1..].to_vec())
    }

    #[test]
    fn wycheproof_asn() {
        let j: J = serde_json::from_str(include_str!(
            "kat/wycheproof-ecdh_brainpoolP256r1_test.json"
        ))
        .unwrap();
        assert_eq!(j["numberOfTests"], 804);
        let (mut valid, mut rejected, mut skipped) = (0usize, 0usize, 0usize);
        for g in j["testGroups"].as_array().unwrap() {
            assert_eq!(g["curve"], "brainpoolP256r1");
            for t in g["tests"].as_array().unwrap() {
                let id = &t["tcId"];
                let flags: Vec<&str> = t["flags"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|f| f.as_str().unwrap())
                    .collect();
                let point = spki_point(&hx(t, "public"));
                let private = scalar(&hx(t, "private"));
                match (t["result"].as_str().unwrap(), point) {
                    ("valid", Some(p)) => {
                        assert_eq!(p.len(), PK, "tcId {id}");
                        let got = alg()
                            .agree(&sk(&private), &pk(&p))
                            .unwrap_or_else(|e| panic!("valid rejected: tcId {id}: {e:?}"));
                        assert_eq!(got.as_bytes(), hx(t, "shared"), "shared tcId {id}");
                        valid += 1;
                    }
                    ("valid", None) => panic!("valid case with unparsable key: tcId {id}"),
                    ("invalid", Some(p))
                        if flags.iter().any(|f| {
                            [
                                "InvalidCurveAttack",
                                "ModifiedPublicPoint",
                                "IsomorphicPublicKey",
                            ]
                            .contains(f)
                        }) =>
                    {
                        assert!(
                            alg().agree(&sk(&private), &pk(&p)).is_err(),
                            "invalid point accepted: tcId {id}"
                        );
                        rejected += 1;
                    }
                    _ => skipped += 1, // ASN-level, other-curve or parameter-encoding cases: not this API's layer
                }
            }
        }
        eprintln!("wycheproof brainpoolP256r1: valid {valid}, invalid points rejected {rejected}, skipped {skipped}");
        assert!(valid >= 517 && rejected >= 1);
    }
}
