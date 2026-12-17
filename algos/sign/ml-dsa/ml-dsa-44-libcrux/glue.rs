//! Adapter: libcrux `libcrux-ml-dsa` (FIPS 204) -> nextssl `Sign`, parameter set ML-DSA-44.
//! Fast variant of `ml-dsa-44` with the same encodings.
//!
//! The private key is the 32-byte seed xi (as `ml-dsa-44`); each signature expands it again with
//! libcrux's keygen (the expanded key is wiped afterwards). The public key and signature use the
//! FIPS 204 encodings (1312 / 2420 bytes). `ctx` is the FIPS 204 context string (0..=255 bytes).
//! Signing is hedged by default (32 bytes from the caller's `EntropySource`); parameter
//! `deterministic = 1` selects the deterministic variant (rnd = 0^32, FIPS 204 3.4). libcrux picks
//! AVX2 (x86_64) or NEON (aarch64) at run time and the portable code elsewhere.
//! A prepared key (`Sign::signing_key`) expands the seed once and keeps the expanded key (zeroized on drop).

use libcrux_ml_dsa::ml_dsa_44 as up;
use nextssl_core::{
    check_len, EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign,
    Signature, SigningKey, Sizes, Zeroize, Zeroizing,
};

const PK: usize = 1312;
const SK: usize = 32;
const ESK: usize = 2560;
const SIG: usize = 2420;
const CTX_MAX: usize = 255;

struct Imp {
    deterministic: bool,
}

fn exact(what: &'static str, got: usize, n: usize) -> Result<()> {
    check_len(what, got, n, n)
}

/// Signs with an expanded signing key. `rnd` is 0^32 (deterministic) or 32 caller bytes.
fn sign_expanded(esk: &[u8; ESK], msg: &[u8], ctx: &[u8], rnd: [u8; 32]) -> Result<Vec<u8>> {
    check_len("ctx", ctx.len(), 0, CTX_MAX)?;
    let mut key = up::MLDSA44SigningKey::new(*esk);
    let r = up::sign(&key, msg, ctx, rnd).map_err(|_| Error::Backend("ml-dsa-44 sign failed"));
    key.as_ref_mut().zeroize();
    Ok(r?.as_ref().to_vec())
}

fn draw(deterministic: bool, rng: &mut dyn EntropySource) -> Result<[u8; 32]> {
    let mut rnd = [0u8; 32];
    if !deterministic {
        rng.fill(&mut rnd)?;
    }
    Ok(rnd)
}

/// The seed expanded once, for many signatures.
struct Prepared {
    esk: Zeroizing<[u8; ESK]>,
    deterministic: bool,
}

impl SigningKey for Prepared {
    fn sign(&self, msg: &[u8], ctx: &[u8], rng: &mut dyn EntropySource) -> Result<Signature> {
        check_len("ctx", ctx.len(), 0, CTX_MAX)?;
        let mut rnd = draw(self.deterministic, rng)?;
        let r = sign_expanded(&self.esk, msg, ctx, rnd);
        rnd.zeroize();
        Signature::from_bytes(&r?, Len::fixed(SIG))
    }
}

impl Sign for Imp {
    fn signing_key(&self, sk: &PrivateKey) -> Result<Option<Box<dyn SigningKey>>> {
        exact("sk", sk.len(), SK)?;
        let mut xi = [0u8; SK];
        xi.copy_from_slice(sk.as_bytes());
        let mut kp = up::generate_key_pair(xi);
        xi.zeroize();
        let mut esk = Zeroizing::new([0u8; ESK]);
        esk.copy_from_slice(kp.signing_key.as_ref());
        kp.signing_key.as_ref_mut().zeroize();
        Ok(Some(Box::new(Prepared {
            esk,
            deterministic: self.deterministic,
        })))
    }

    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            sig: Some(Len::fixed(SIG)),
            seed: Some(Len::fixed(SK)),
            ctx: Some(Len::range(0, CTX_MAX)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        exact("seed", seed.len(), SK)?;
        let mut xi = [0u8; SK];
        xi.copy_from_slice(seed.as_bytes());
        let mut kp = up::generate_key_pair(xi);
        xi.zeroize();
        kp.signing_key.as_ref_mut().zeroize();
        Ok((
            PublicKey::from_bytes(kp.verification_key.as_ref(), Len::fixed(PK))?,
            PrivateKey::from_bytes(seed.as_bytes(), Len::fixed(SK))?,
        ))
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        exact("sk", sk.len(), SK)?;
        check_len("ctx", ctx.len(), 0, CTX_MAX)?;
        let mut rnd = draw(self.deterministic, rng)?;
        let mut xi = [0u8; SK];
        xi.copy_from_slice(sk.as_bytes());
        let mut kp = up::generate_key_pair(xi);
        xi.zeroize();
        let r = sign_expanded(kp.signing_key.as_ref(), msg, ctx, rnd);
        kp.signing_key.as_ref_mut().zeroize();
        rnd.zeroize();
        Signature::from_bytes(&r?, Len::fixed(SIG))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        exact("pk", pk.len(), PK)?;
        exact("sig", sig.len(), SIG)?;
        check_len("ctx", ctx.len(), 0, CTX_MAX)?;
        let mut v = [0u8; PK];
        v.copy_from_slice(pk.as_bytes());
        let mut s = [0u8; SIG];
        s.copy_from_slice(sig.as_bytes());
        let vk = up::MLDSA44VerificationKey::new(v);
        let sg = up::MLDSA44Signature::new(s);
        Ok(up::verify(&vk, msg, ctx, &sg).is_ok())
    }
}

/// Registry constructor. Parameter `deterministic` (0 = hedged, default; 1 = deterministic).
pub fn new(params: &Params) -> Result<Box<dyn Sign>> {
    let deterministic = match params.opt_u32("deterministic")? {
        None | Some(0) => false,
        Some(1) => true,
        Some(_) => return Err(Error::ParamOutOfRange("deterministic")),
    };
    Ok(Box::new(Imp { deterministic }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    use nextssl_core::Value;
    use serde_json::Value as J;

    fn unhex(s: &str) -> Vec<u8> {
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
    fn sg(b: &[u8]) -> Signature {
        Signature::from_bytes(b, any()).unwrap()
    }
    fn seed(b: &[u8]) -> Seed {
        Seed::from_bytes(b, any()).unwrap()
    }

    /// The prepared key signs exactly as the one-shot path: equal deterministic signatures, both verify,
    /// a short key is refused at once.
    #[test]
    fn prepared_key_matches() {
        let a = alg(true);
        let mut r = FixedEntropy::new(&[7u8; 64]);
        let (p, k) = a.keygen(&mut r).unwrap();
        let prep = a
            .signing_key(&k)
            .unwrap()
            .expect("libcrux prepares its key");
        for (m, c) in [
            (&b""[..], &b""[..]),
            (b"message", b"ctx"),
            (&[9u8; 1000][..], &[1u8; 255][..]),
        ] {
            let one = a.sign(&k, m, c, &mut r).unwrap();
            let two = prep.sign(m, c, &mut r).unwrap();
            assert_eq!(one.as_bytes(), two.as_bytes());
            assert!(a.verify(&p, m, c, &two).unwrap());
        }
        assert!(prep.sign(b"m", &[0u8; 256], &mut r).is_err());
        assert!(a.signing_key(&sk(&[0u8; SK - 1])).is_err());
        let h = alg(false).signing_key(&k).unwrap().unwrap();
        assert!(a
            .verify(&p, b"hedged", b"", &h.sign(b"hedged", b"", &mut r).unwrap())
            .unwrap());
    }

    #[test]
    fn acvp_keygen() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-keygen.json")).unwrap();
        let v = j["vectors"].as_array().unwrap();
        assert_eq!(v.len(), 25);
        for t in v {
            let s = hx(t, "seed");
            let (p, k) = alg(false).keygen_from_seed(&seed(&s)).unwrap();
            assert_eq!(p.as_bytes(), hx(t, "pk"), "pk tcId {}", t["tcId"]);
            assert_eq!(k.as_bytes(), &s[..]);
            let kp = up::generate_key_pair(s.as_slice().try_into().unwrap());
            assert_eq!(
                &kp.signing_key.as_ref()[..],
                hx(t, "sk"),
                "sk tcId {}",
                t["tcId"]
            );
        }
    }

    #[test]
    fn acvp_siggen_external_pure() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-siggen.json")).unwrap();
        let v = j["vectors"].as_array().unwrap();
        assert_eq!(v.len(), 30);
        let (mut det, mut hedged) = (0, 0);
        for t in v {
            let deterministic = t["deterministic"].as_bool().unwrap();
            let esk: [u8; ESK] = hx(t, "sk").try_into().unwrap();
            let rnd: [u8; 32] = if deterministic {
                [0; 32]
            } else {
                hx(t, "rnd").try_into().unwrap()
            };
            let s = sign_expanded(&esk, &hx(t, "message"), &hx(t, "context"), rnd).unwrap();
            assert_eq!(s, hx(t, "signature"), "sig tcId {}", t["tcId"]);
            if deterministic {
                det += 1
            } else {
                hedged += 1
            }
        }
        assert_eq!((det, hedged), (15, 15));
    }

    #[test]
    fn acvp_sigver_external_pure() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-sigver.json")).unwrap();
        let v = j["vectors"].as_array().unwrap();
        assert_eq!(v.len(), 15);
        let (mut pass, mut fail) = (0, 0);
        for t in v {
            let expect = t["testPassed"].as_bool().unwrap();
            let r = alg(false).verify(
                &pk(&hx(t, "pk")),
                &hx(t, "message"),
                &hx(t, "context"),
                &sg(&hx(t, "signature")),
            );
            if expect {
                assert!(matches!(r, Ok(true)), "should verify, tcId {}", t["tcId"]);
                pass += 1;
            } else {
                assert!(
                    !matches!(r, Ok(true)),
                    "must be rejected, tcId {}",
                    t["tcId"]
                );
                fail += 1;
            }
        }
        assert_eq!((pass, fail), (3, 12));
    }

    /// Differential: equal to the RustCrypto ml-dsa-44 crate (keys; deterministic and hedged
    /// signatures with the same rnd) on 100 random seeds, and each verifies the other's signatures.
    #[test]
    fn equals_ml_dsa_44_crate() {
        let mut st = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    st ^= st << 13;
                    st ^= st >> 7;
                    st ^= st << 17;
                    st as u8
                })
                .collect()
        };
        for det in [true, false] {
            let p = Params::new().with("deterministic", Value::U32(det as u32));
            let (a, b) = (alg(det), nextssl_algo_ml_dsa_44::new(&p).unwrap());
            for i in 0..50 {
                let s = seed(&rnd(32));
                let (p1, k1) = a.keygen_from_seed(&s).unwrap();
                let (p2, k2) = b.keygen_from_seed(&s).unwrap();
                assert_eq!(p1.as_bytes(), p2.as_bytes());
                assert_eq!(k1.as_bytes(), k2.as_bytes());
                let (msg, ctx, r) = (rnd(i * 7), rnd(i % 40), rnd(32));
                let s1 = a.sign(&k1, &msg, &ctx, &mut FixedEntropy::new(&r)).unwrap();
                let s2 = b.sign(&k2, &msg, &ctx, &mut FixedEntropy::new(&r)).unwrap();
                assert_eq!(s1.as_bytes(), s2.as_bytes(), "det={det} i={i}");
                assert!(b.verify(&p1, &msg, &ctx, &s1).unwrap());
                assert!(a.verify(&p2, &msg, &ctx, &s2).unwrap());
            }
        }
    }

    #[test]
    fn sign_verify_roundtrip_both_modes() {
        let (p, s) = alg(false).keygen_from_seed(&seed(&[9u8; 32])).unwrap();
        let mut dry = FixedEntropy::new(&[]);
        let d1 = alg(true).sign(&s, b"m", b"ctx", &mut dry).unwrap();
        let d2 = alg(true).sign(&s, b"m", b"ctx", &mut dry).unwrap();
        assert_eq!(d1, d2, "deterministic mode never reads rng");
        let mut r = FixedEntropy::new(&[5u8; 32]);
        let h = alg(false).sign(&s, b"m", b"ctx", &mut r).unwrap();
        assert_eq!(r.remaining(), 0);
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
    fn context_and_length_validation() {
        let a = alg(true);
        let (p, s) = a.keygen_from_seed(&seed(&[1u8; 32])).unwrap();
        let mut rng = FixedEntropy::new(&[]);
        let ok255 = a.sign(&s, b"m", &[7u8; 255], &mut rng).unwrap();
        assert!(a.verify(&p, b"m", &[7u8; 255], &ok255).unwrap());
        let bad_len = |r: Result<()>| matches!(r, Err(Error::InvalidLength { .. }));
        assert!(bad_len(a.sign(&s, b"m", &[7u8; 256], &mut rng).map(|_| ())));
        assert!(bad_len(a.verify(&p, b"m", &[7u8; 256], &ok255).map(|_| ())));
        assert!(bad_len(
            a.sign(&sk(&[0u8; 31]), b"m", b"", &mut rng).map(|_| ())
        ));
        assert!(bad_len(
            a.sign(&sk(&[0u8; ESK]), b"m", b"", &mut rng).map(|_| ())
        ));
        assert!(bad_len(
            a.verify(&pk(&p.as_bytes()[1..]), b"m", b"", &ok255)
                .map(|_| ())
        ));
        assert!(bad_len(
            a.verify(&p, b"m", b"", &sg(&ok255.as_bytes()[1..]))
                .map(|_| ())
        ));
        assert!(bad_len(a.keygen_from_seed(&seed(&[0u8; 33])).map(|_| ())));
        assert!(matches!(
            new(&Params::new().with("deterministic", Value::U32(2))),
            Err(Error::ParamOutOfRange(_))
        ));
        let mut bad = ok255.as_bytes().to_vec();
        bad[100] ^= 1;
        assert!(!matches!(
            a.verify(&p, b"m", &[7u8; 255], &sg(&bad)),
            Ok(true)
        ));
    }
}
