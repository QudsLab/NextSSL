//! Adapter: sphincsplus `shake-avx2` (FIPS 205; symbols renamed `nextssl__slh_dsa_shake_256s_avx2__*`) -> nextssl `Sign`,
//! parameter set SLH-DSA-SHAKE-256s. Fast variant of `slh-dsa-shake-256s` with the same encodings.
//!
//! Used on CPUs with AVX2 and BMI2; on others, and on targets other than x86_64, the slh-dsa-shake-256s crate does the
//! work. sk = `SK.seed || SK.prf || PK.seed || PK.root` (128 bytes), pk = `PK.seed || PK.root` (64 bytes), seed =
//! `SK.seed || SK.prf || PK.seed` (96 bytes), `ctx` = the FIPS 205 context string (0..=255 bytes). Signing is
//! hedged by default (32 bytes from the caller's `EntropySource`); parameter `deterministic = 1` uses `PK.seed`
//! instead and reads nothing.

use nextssl_core::{
    EntropySource, Error, Params, PrivateKey, PublicKey, Result, Seed, Sign,
    Signature as NxSignature, Sizes,
};

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod avx2 {
    use core::ffi::c_int;
    use nextssl_core::{
        check_len, EntropySource, Error, Len, PrivateKey, PublicKey, Result, Seed, Signature,
    };
    use zeroize::Zeroizing;

    const N: usize = 32;
    const PK: usize = 64;
    const SK: usize = 128;
    const SIG: usize = 29792;
    const SEED: usize = 96;
    const CTX_MAX: usize = 255;

    extern "C" {
        #[link_name = "nextssl__slh_dsa_shake_256s_avx2__crypto_sign_seed_keypair"]
        fn seed_keypair(pk: *mut u8, sk: *mut u8, seed: *const u8) -> c_int;
        #[link_name = "nextssl__slh_dsa_shake_256s_avx2__crypto_sign_signature_derand"]
        fn signature_derand(
            sig: *mut u8,
            siglen: *mut usize,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            sk: *const u8,
            addrnd: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__slh_dsa_shake_256s_avx2__crypto_sign_verify"]
        fn sign_verify(
            sig: *const u8,
            siglen: usize,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            pk: *const u8,
        ) -> c_int;
    }

    /// The compiled code needs AVX2 and BMI2.
    pub fn capable() -> bool {
        std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("bmi2")
    }

    /// Only call when [`capable`], like the two functions below.
    pub fn keygen(seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        check_len("seed", seed.len(), SEED, SEED)?;
        let mut pk = [0u8; PK];
        let mut sk = Zeroizing::new([0u8; SK]);
        // SAFETY: pk and sk are writable buffers of this parameter set's sizes, seed is 3N readable bytes.
        let rc =
            unsafe { seed_keypair(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_bytes().as_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("slh-dsa keygen failed"));
        }
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk[..], Len::fixed(SK))?,
        ))
    }

    pub fn sign(
        deterministic: bool,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        check_len("ctx", ctx.len(), 0, CTX_MAX)?;
        check_len("sk", sk.len(), SK, SK)?;
        let key = sk.as_bytes();
        let mut r = Zeroizing::new([0u8; N]);
        if deterministic {
            r.copy_from_slice(&key[2 * N..3 * N]); // PK.seed
        } else {
            rng.fill(&mut r[..])?;
        }
        let mut sig = vec![0u8; SIG];
        let mut len = 0usize;
        // SAFETY: sig is SIG writable bytes (the fixed signature size), len a valid size_t; msg, ctx, key (SK bytes)
        // and r (N bytes) are readable for the lengths passed, and the C code keeps no pointer.
        let rc = unsafe {
            signature_derand(
                sig.as_mut_ptr(),
                &mut len,
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                key.as_ptr(),
                r.as_ptr(),
            )
        };
        if rc != 0 || len != SIG {
            return Err(Error::Backend("slh-dsa sign failed"));
        }
        Signature::from_bytes(&sig, Len::fixed(SIG))
    }

    pub fn verify(pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        check_len("pk", pk.len(), PK, PK)?;
        check_len("sig", sig.len(), SIG, SIG)?;
        check_len("ctx", ctx.len(), 0, CTX_MAX)?;
        // SAFETY: every pointer is readable for the length passed next to it; pk is PK bytes.
        let rc = unsafe {
            sign_verify(
                sig.as_bytes().as_ptr(),
                SIG,
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                pk.as_bytes().as_ptr(),
            )
        };
        Ok(rc == 0)
    }
}

struct SlhDsa {
    /// The slh-dsa-shake-256s crate, for CPUs and targets without the AVX2 code.
    other: Box<dyn Sign>,
    #[cfg(target_arch = "x86_64")]
    avx2: bool,
    #[cfg(target_arch = "x86_64")]
    deterministic: bool,
}

impl Sign for SlhDsa {
    fn sizes(&self) -> Sizes {
        self.other.sizes()
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        #[cfg(target_arch = "x86_64")]
        if self.avx2 {
            return avx2::keygen(seed);
        }
        self.other.keygen_from_seed(seed)
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<NxSignature> {
        #[cfg(target_arch = "x86_64")]
        if self.avx2 {
            return avx2::sign(self.deterministic, sk, msg, ctx, rng);
        }
        self.other.sign(sk, msg, ctx, rng)
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &NxSignature) -> Result<bool> {
        #[cfg(target_arch = "x86_64")]
        if self.avx2 {
            return avx2::verify(pk, msg, ctx, sig);
        }
        self.other.verify(pk, msg, ctx, sig)
    }
}

/// Registry constructor. Parameter `deterministic` (0 = hedged, default; 1 = deterministic).
pub fn new(params: &Params) -> Result<Box<dyn Sign>> {
    let _deterministic = match params.opt_u32("deterministic")? {
        None | Some(0) => false,
        Some(1) => true,
        Some(_) => return Err(Error::ParamOutOfRange("deterministic")),
    };
    Ok(Box::new(SlhDsa {
        other: nextssl_algo_slh_dsa_shake_256s::new(params)?,
        #[cfg(target_arch = "x86_64")]
        avx2: avx2::capable(),
        #[cfg(target_arch = "x86_64")]
        deterministic: _deterministic,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Len;
    const N: usize = 32;
    const SK: usize = 128;
    const SIG: usize = 29792;
    const SEED: usize = 96;
    use nextssl_core::testing::FixedEntropy;
    use nextssl_core::Value;
    use serde_json::Value as J;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hx(v: &J, k: &str) -> Vec<u8> {
        unhex(v[k].as_str().unwrap_or_else(|| panic!("missing {k}")))
    }
    fn alg(det: bool) -> Box<dyn Sign> {
        new(&Params::new().with("deterministic", Value::U32(det as u32))).unwrap()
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
    fn sg(b: &[u8]) -> NxSignature {
        NxSignature::from_bytes(b, any()).unwrap()
    }
    fn nxseed(b: &[u8]) -> Seed {
        Seed::from_bytes(b, any()).unwrap()
    }

    #[test]
    #[ignore = "deep test (~15 s in CI): run with --ignored"]
    fn acvp_keygen() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-keygen.json")).unwrap();
        let v = j["vectors"].as_array().unwrap();
        assert_eq!(v.len(), 5);
        for t in v {
            let s = [hx(t, "skSeed"), hx(t, "skPrf"), hx(t, "pkSeed")].concat();
            let (p, k) = alg(false).keygen_from_seed(&nxseed(&s)).unwrap();
            assert_eq!(p.as_bytes(), hx(t, "pk"), "pk tcId {}", t["tcId"]);
            assert_eq!(k.as_bytes(), hx(t, "sk"), "sk tcId {}", t["tcId"]);
        }
    }

    #[test]
    #[ignore = "deep test (~75 s in CI): run with --ignored"]
    fn acvp_siggen_external_pure() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-siggen.json")).unwrap();
        let v = j["vectors"].as_array().unwrap();
        assert_eq!(v.len(), 2);
        let (mut det, mut hedged) = (0, 0);
        for t in v {
            let deterministic = t["deterministic"].as_bool().unwrap();
            let mut rng = if deterministic {
                FixedEntropy::new(&[])
            } else {
                FixedEntropy::new(&hx(t, "additionalRandomness"))
            };
            let s = alg(deterministic)
                .sign(
                    &sk(&hx(t, "sk")),
                    &hx(t, "message"),
                    &hx(t, "context"),
                    &mut rng,
                )
                .unwrap();
            assert_eq!(s.as_bytes(), hx(t, "signature"), "sig tcId {}", t["tcId"]);
            assert_eq!(
                rng.remaining(),
                0,
                "randomness consumed, tcId {}",
                t["tcId"]
            );
            if deterministic {
                det += 1
            } else {
                hedged += 1
            }
        }
        assert_eq!((det, hedged), (1, 1));
    }

    #[test]
    fn acvp_sigver_external_pure() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-sigver.json")).unwrap();
        let v = j["vectors"].as_array().unwrap();
        assert_eq!(v.len(), 7);
        let (mut pass, mut fail) = (0, 0);
        for t in v {
            let r = alg(false).verify(
                &pk(&hx(t, "pk")),
                &hx(t, "message"),
                &hx(t, "context"),
                &sg(&hx(t, "signature")),
            );
            if t["testPassed"].as_bool().unwrap() {
                assert!(matches!(r, Ok(true)), "should verify, tcId {}", t["tcId"]);
                pass += 1;
            } else {
                assert!(
                    !matches!(r, Ok(true)),
                    "must be rejected, tcId {} ({})",
                    t["tcId"],
                    t["reason"]
                );
                fail += 1;
            }
        }
        assert_eq!((pass, fail), (1, 6));
    }

    #[test]
    #[ignore = "deep test (~77 s in CI): run with --ignored"]
    fn sign_verify_roundtrip_both_modes() {
        let (p, s) = alg(false).keygen_from_seed(&nxseed(&[9u8; SEED])).unwrap();
        let mut dry = FixedEntropy::new(&[]);
        let d1 = alg(true).sign(&s, b"m", b"ctx", &mut dry).unwrap();
        // deterministic mode never reads the rng (the empty source would fail otherwise)
        let mut r = FixedEntropy::new(&[5u8; N]);
        let h = alg(false).sign(&s, b"m", b"ctx", &mut r).unwrap();
        assert_eq!(r.remaining(), 0);
        assert_ne!(h, d1);
        for sig in [&d1, &h] {
            assert!(alg(false).verify(&p, b"m", b"ctx", sig).unwrap());
            assert!(!alg(false).verify(&p, b"m", b"other", sig).unwrap());
            assert!(!alg(false).verify(&p, b"x", b"ctx", sig).unwrap());
        }
        let mut empty = FixedEntropy::new(&[]);
        assert!(matches!(
            alg(false).sign(&s, b"m", b"", &mut empty),
            Err(Error::EntropyFailure(_))
        ));
    }

    #[test]
    #[ignore = "deep test (~40 s in CI): run with --ignored"]
    fn context_and_length_validation() {
        let a = alg(true);
        let (p, s) = a.keygen_from_seed(&nxseed(&[1u8; SEED])).unwrap();
        let mut rng = FixedEntropy::new(&[]);
        let sig = a.sign(&s, b"m", &[7u8; 255], &mut rng).unwrap();
        assert!(a.verify(&p, b"m", &[7u8; 255], &sig).unwrap());
        let bad_len = |r: Result<()>| matches!(r, Err(Error::InvalidLength { .. }));
        assert!(bad_len(a.sign(&s, b"m", &[7u8; 256], &mut rng).map(|_| ())));
        assert!(bad_len(a.verify(&p, b"m", &[7u8; 256], &sig).map(|_| ())));
        assert!(bad_len(
            a.sign(&sk(&[0u8; SK - 1]), b"m", b"", &mut rng).map(|_| ())
        ));
        assert!(bad_len(
            a.sign(&sk(&[0u8; SK + 1]), b"m", b"", &mut rng).map(|_| ())
        ));
        assert!(bad_len(
            a.verify(&pk(&p.as_bytes()[1..]), b"m", b"", &sig)
                .map(|_| ())
        ));
        assert!(bad_len(
            a.verify(&p, b"m", b"", &sg(&sig.as_bytes()[1..]))
                .map(|_| ())
        ));
        assert!(bad_len(
            a.keygen_from_seed(&nxseed(&[0u8; SEED + 1])).map(|_| ())
        ));
        assert!(bad_len(
            a.keygen_from_seed(&nxseed(&[0u8; SEED - 1])).map(|_| ())
        ));
        assert!(matches!(
            new(&Params::new().with("deterministic", Value::U32(2))),
            Err(Error::ParamOutOfRange(_))
        ));
        let mut bad = sig.as_bytes().to_vec();
        bad[SIG / 2] ^= 1;
        assert!(!matches!(
            a.verify(&p, b"m", &[7u8; 255], &sg(&bad)),
            Ok(true)
        ));
    }

    /// Keys and deterministic signatures equal the slh-dsa-shake-256s crate's, and each side accepts the other's.
    #[test]
    fn equals_slh_dsa_shake_256s_crate() {
        let det = Params::new().with("deterministic", Value::U32(1));
        let reference = nextssl_algo_slh_dsa_shake_256s::new(&det).unwrap();
        for i in 0..1u8 {
            let s: Vec<u8> = (0..SEED)
                .map(|j| (j as u8).wrapping_mul(37) ^ (i * 91 / 2))
                .collect();
            let (p1, k1) = alg(true).keygen_from_seed(&nxseed(&s)).unwrap();
            let (p2, k2) = reference.keygen_from_seed(&nxseed(&s)).unwrap();
            assert_eq!(p1.as_bytes(), p2.as_bytes());
            assert_eq!(k1.as_bytes(), k2.as_bytes());
            let msg = vec![i; 1 + 700 * usize::from(i)];
            let mut dry = FixedEntropy::new(&[]);
            let a = alg(true).sign(&k1, &msg, b"ctx", &mut dry).unwrap();
            let b = reference.sign(&k2, &msg, b"ctx", &mut dry).unwrap();
            assert_eq!(a, b);
            assert!(reference.verify(&p1, &msg, b"ctx", &a).unwrap());
            assert!(alg(true).verify(&p2, &msg, b"ctx", &b).unwrap());
        }
    }
}
