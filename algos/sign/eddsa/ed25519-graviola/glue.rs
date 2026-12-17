//! Adapter: graviola Ed25519 (s2n-bignum's x86_64 / aarch64 assembly in Rust) -> nextssl `Sign`. Fast variant of
//! `ed25519` with the same encodings (RFC 8032): sk = the 32-byte seed, pk = 32 bytes, sig = R || S.
//!
//! Key generation and signing are graviola's; a prepared key (`Sign::signing_key`) expands the seed once. Verification stays with the ed25519 crate, whose `verify_strict` also
//! rejects small-order points.
//!
//! CPUs without the instructions graviola needs (AES, PCLMULQDQ, BMI1/2, ADX, AVX2; on aarch64 AES, PMULL, SHA-2)
//! and other targets run the ed25519 crate. Same results either way.

use nextssl_core::{
    EntropySource, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature as NxSignature,
    SigningKey, Sizes,
};

struct Ed25519(Box<dyn Sign>);

/// graviola asserts these features at every entry point; ask first and use the portable crate without them.
#[cfg(all(
    not(miri),
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", not(target_os = "windows"))
    )
))]
fn fast() -> bool {
    #[cfg(target_arch = "x86_64")]
    if !std::arch::is_x86_feature_detected!("bmi2") {
        return false;
    }
    graviola::util::is_cpu_supported()
}

#[cfg(all(
    not(miri),
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", not(target_os = "windows"))
    )
))]
mod g {
    use graviola::signing::eddsa::Ed25519SigningKey;
    use nextssl_core::{
        check_len, Error, Len, PrivateKey, PublicKey, Result, Seed, Signature as NxSignature,
    };

    fn key(what: &'static str, seed: &[u8]) -> Result<Ed25519SigningKey> {
        check_len(what, seed.len(), 32, 32)?;
        Ed25519SigningKey::from_bytes(seed).map_err(|_| Error::Backend("ed25519 seed length"))
    }

    pub fn keygen_from_seed(seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        let k = key("seed", seed.as_bytes())?;
        Ok((
            PublicKey::from_bytes(&k.public_key().as_bytes(), Len::fixed(32))?,
            PrivateKey::from_bytes(seed.as_bytes(), Len::fixed(32))?,
        ))
    }

    pub fn sign(sk: &PrivateKey, msg: &[u8], ctx: &[u8]) -> Result<NxSignature> {
        // Ed25519 has no context string: a non-empty one is an error, never ignored.
        check_len("ctx", ctx.len(), 0, 0)?;
        NxSignature::from_bytes(&key("sk", sk.as_bytes())?.sign(msg), Len::fixed(64))
    }

    /// graviola's signing key: the expanded seed and the public key derived from it, computed once.
    pub struct Prepared(Ed25519SigningKey);

    pub fn prepare(sk: &PrivateKey) -> Result<Prepared> {
        Ok(Prepared(key("sk", sk.as_bytes())?))
    }

    impl Prepared {
        pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<NxSignature> {
            check_len("ctx", ctx.len(), 0, 0)?;
            NxSignature::from_bytes(&self.0.sign(msg), Len::fixed(64))
        }
    }
}

#[cfg(all(
    not(miri),
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", not(target_os = "windows"))
    )
))]
impl SigningKey for g::Prepared {
    fn sign(&self, msg: &[u8], ctx: &[u8], _rng: &mut dyn EntropySource) -> Result<NxSignature> {
        g::Prepared::sign(self, msg, ctx)
    }
}

impl Sign for Ed25519 {
    fn sizes(&self) -> Sizes {
        self.0.sizes()
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        #[cfg(all(
            not(miri),
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_os = "windows"))
            )
        ))]
        if fast() {
            return g::keygen_from_seed(seed);
        }
        self.0.keygen_from_seed(seed)
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<NxSignature> {
        #[cfg(all(
            not(miri),
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_os = "windows"))
            )
        ))]
        if fast() {
            return g::sign(sk, msg, ctx);
        }
        self.0.sign(sk, msg, ctx, rng)
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &NxSignature) -> Result<bool> {
        self.0.verify(pk, msg, ctx, sig)
    }

    fn signing_key(&self, sk: &PrivateKey) -> Result<Option<Box<dyn SigningKey>>> {
        #[cfg(all(
            not(miri),
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_os = "windows"))
            )
        ))]
        if fast() {
            return Ok(Some(Box::new(g::prepare(sk)?)));
        }
        self.0.signing_key(sk)
    }
}

/// Registry constructor. Ed25519 takes no parameters.
pub fn new(params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(Ed25519(nextssl_algo_ed25519::new(params)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    use nextssl_core::{Error, Len};
    use serde_json::Value as J;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex");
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
    fn sg(b: &[u8]) -> NxSignature {
        NxSignature::from_bytes(b, any()).unwrap()
    }
    fn alg() -> Box<dyn Sign> {
        new(&Params::new()).unwrap()
    }

    #[test]
    fn rfc8032_section_7_1() {
        let j: J = serde_json::from_str(include_str!("kat/rfc8032-7.1.json")).unwrap();
        let v = j["vectors"].as_array().unwrap();
        assert_eq!(v.len(), 5);
        let mut rng = FixedEntropy::new(&[]);
        for t in v {
            let seed = Seed::from_bytes(&hx(t, "sk"), any()).unwrap();
            let (p, s) = alg().keygen_from_seed(&seed).unwrap();
            assert_eq!(p.as_bytes(), hx(t, "pk"), "pk {}", t["id"]);
            let sig = alg().sign(&s, &hx(t, "msg"), b"", &mut rng).unwrap();
            assert_eq!(sig.as_bytes(), hx(t, "sig"), "sig {}", t["id"]);
            assert!(alg().verify(&p, &hx(t, "msg"), b"", &sig).unwrap());
            assert!(!alg().verify(&p, b"tampered", b"", &sig).unwrap());
        }
    }

    #[test]
    fn wycheproof_ed25519() {
        let j: J = serde_json::from_str(include_str!("kat/wycheproof-ed25519_test.json")).unwrap();
        assert_eq!(j["numberOfTests"], 210);
        let (mut valid, mut invalid, mut acceptable, mut acc_accepted) = (0, 0, 0, 0);
        for g in j["testGroups"].as_array().unwrap() {
            let key = unhex(g["publicKey"]["pk"].as_str().unwrap());
            for t in g["tests"].as_array().unwrap() {
                let r = alg().verify(&pk(&key), &hx(t, "msg"), b"", &sg(&hx(t, "sig")));
                let id = &t["tcId"];
                match t["result"].as_str().unwrap() {
                    "valid" => {
                        assert!(matches!(r, Ok(true)), "valid rejected: tcId {id}");
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(!matches!(r, Ok(true)), "invalid accepted: tcId {id}");
                        invalid += 1;
                    }
                    "acceptable" => {
                        // Torsion keys: either answer is allowed by Wycheproof. verify_strict must
                        // still reject every small-order public key.
                        acceptable += 1;
                        if matches!(r, Ok(true)) {
                            acc_accepted += 1;
                            assert!(
                                !t["flags"]
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .any(|f| f == "SmallOrderPublicKey"),
                                "small-order key accepted: tcId {id}"
                            );
                        }
                    }
                    other => panic!("unknown result {other}"),
                }
            }
        }
        assert_eq!((valid, invalid, acceptable), (117, 64, 29));
        // Mixed-order (non-small-order torsion) keys that satisfy the cofactored equation are
        // accepted by verify_strict; Wycheproof marks them acceptable. Pin the observed count.
        assert_eq!(acc_accepted, 21);
    }

    #[test]
    fn validation() {
        let a = alg();
        let mut rng = FixedEntropy::new(&[]);
        let seed = Seed::from_bytes(&[3u8; 32], any()).unwrap();
        let (p, s) = a.keygen_from_seed(&seed).unwrap();
        let sig = a.sign(&s, b"m", b"", &mut rng).unwrap();
        let bad = |r: Result<()>| matches!(r, Err(Error::InvalidLength { .. }));
        assert!(bad(a.sign(&s, b"m", b"ctx", &mut rng).map(|_| ())));
        assert!(bad(a.verify(&p, b"m", b"ctx", &sig).map(|_| ())));
        assert!(bad(a
            .sign(
                &PrivateKey::from_bytes(&[0u8; 31], any()).unwrap(),
                b"m",
                b"",
                &mut rng
            )
            .map(|_| ())));
        assert!(bad(a
            .keygen_from_seed(&Seed::from_bytes(&[0u8; 33], any()).unwrap())
            .map(|_| ())));
        assert!(bad(a.verify(&pk(&[0u8; 31]), b"m", b"", &sig).map(|_| ())));
        assert!(bad(a
            .verify(&p, b"m", b"", &sg(&sig.as_bytes()[..63]))
            .map(|_| ())));
        let mut flipped = sig.as_bytes().to_vec();
        flipped[0] ^= 1;
        assert!(!matches!(a.verify(&p, b"m", b"", &sg(&flipped)), Ok(true)));
        // y = 2 is not on the curve: a malformed key is an error, not Ok(false).
        let mut notpoint = [0u8; 32];
        notpoint[0] = 2;
        assert!(matches!(
            a.verify(&pk(&notpoint), b"m", b"", &sig),
            Err(Error::InvalidInput(_))
        ));
        // keygen() draws exactly one 32-byte seed from the entropy source.
        let mut e = FixedEntropy::new(&[3u8; 32]);
        let (p2, _) = a.keygen(&mut e).unwrap();
        assert_eq!(p2, p);
        assert_eq!(e.remaining(), 0);
    }

    /// Same keys and signatures as the ed25519 crate for messages around the SHA-512 block boundaries.
    #[test]
    fn matches_reference() {
        let reference = nextssl_algo_ed25519::new(&Params::new()).unwrap();
        let mut rng = FixedEntropy::new(&[]);
        for i in 0..64usize {
            let seed: Vec<u8> = (0..32).map(|j| (j * 29 + i * 71 + 5) as u8).collect();
            let seed = Seed::from_bytes(&seed, any()).unwrap();
            let msg: Vec<u8> = (0..i * 5).map(|j| (j * 7 + i) as u8).collect();
            let (p, s) = alg().keygen_from_seed(&seed).unwrap();
            let (rp, rs) = reference.keygen_from_seed(&seed).unwrap();
            assert_eq!((p.as_bytes(), s.as_bytes()), (rp.as_bytes(), rs.as_bytes()));
            let a = alg().sign(&s, &msg, b"", &mut rng).unwrap();
            assert_eq!(a, reference.sign(&s, &msg, b"", &mut rng).unwrap());
            assert!(alg().verify(&p, &msg, b"", &a).unwrap());
        }
    }
}
