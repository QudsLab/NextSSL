//! Adapter: graviola P-256 (s2n-bignum's x86_64 / aarch64 assembly in Rust) -> nextssl `Sign`, ECDSA with SHA-256.
//! Fast variant of `ecdsa-p256` with the same encodings, the same parameter `deterministic` and the same
//! signatures, byte for byte.
//!
//! - Verification and key generation from a seed are graviola's.
//! - Signing: graviola's own `sign` takes its randomness from the operating system, which would ignore the caller's
//!   entropy source. So signing is RustCrypto's `sign_prehashed_rfc6979` / `sign_prehashed` (ecdsa 0.17, hazmat.rs)
//!   step by step, with its crates for the RFC 6979 nonce and the scalar arithmetic; only the costly step
//!   R = k x G is graviola's. Tests compare every signature with the ecdsa-p256 crate.
//!
//! CPUs without the instructions graviola needs (AES, PCLMULQDQ, BMI1/2, ADX, AVX2; on aarch64 AES, PMULL, SHA-2)
//! and other targets run the ecdsa-p256 crate. Same results either way.

use nextssl_core::{
    EntropySource, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature as NxSignature,
    Sizes,
};

struct Ecdsa {
    slow: Box<dyn Sign>,
    #[cfg(all(
        not(miri),
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_os = "windows"))
        )
    ))]
    deterministic: bool,
}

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
    use graviola::hashing::Sha256;
    use graviola::key_agreement::p256::StaticPrivateKey;
    use graviola::signing::ecdsa::{VerifyingKey, P256};
    use nextssl_core::{
        EntropySource, Error, Len, PrivateKey, PublicKey, Result, Seed, Signature as NxSignature,
        Zeroize, Zeroizing,
    };
    use p256::ecdsa::Signature as UpSig;
    use p256::elliptic_curve::{
        ops::{Invert, Reduce},
        Curve, PrimeField,
    };
    use p256::{FieldBytes, NistP256, NonZeroScalar, Scalar};
    use sha2::Digest;

    const PK: usize = 65;
    const SK: usize = 32;
    const SIG: usize = 64;
    const KEYGEN_TRIES: usize = 64;

    const RANGE: Error = Error::InvalidInput("NIST P-256 scalar out of range");

    fn check(what: &'static str, got: usize, want: usize) -> Result<()> {
        nextssl_core::check_len(what, got, want, want)
    }

    /// The bytes as an integer mod n (the hash, and the x-coordinate of R).
    fn reduced(b: &[u8]) -> Result<Scalar> {
        let b = FieldBytes::try_from(b).map_err(|_| Error::Backend("ecdsa field length"))?;
        Ok(<Scalar as Reduce<FieldBytes>>::reduce(&b))
    }

    fn pack(key: &StaticPrivateKey, sk: &[u8]) -> Result<(PublicKey, PrivateKey)> {
        Ok((
            PublicKey::from_bytes(&key.public_key_uncompressed(), Len::fixed(PK))?,
            PrivateKey::from_bytes(sk, Len::fixed(SK))?,
        ))
    }

    pub fn keygen_from_seed(seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        check("seed", seed.len(), SK)?;
        let key = StaticPrivateKey::from_bytes(seed.as_bytes()).map_err(|_| RANGE)?;
        pack(&key, seed.as_bytes())
    }

    pub fn keygen(rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        // As the base crate (FIPS 186-5 B.4.2, testing candidates): draw a field-size string, accept it if
        // 1 <= d < n, otherwise draw again.
        let mut buf = Zeroizing::new([0u8; SK]);
        for _ in 0..KEYGEN_TRIES {
            rng.fill(&mut buf[..])?;
            if let Ok(key) = StaticPrivateKey::from_bytes(&buf[..]) {
                return pack(&key, &buf[..]);
            }
        }
        Err(Error::Backend(
            "ecdsa keygen: no valid scalar after 64 draws",
        ))
    }

    pub fn sign(
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: Option<&mut dyn EntropySource>,
    ) -> Result<NxSignature> {
        check("ctx", ctx.len(), 0)?;
        check("sk", sk.len(), SK)?;
        let d = Zeroizing::new(NonZeroScalar::try_from(sk.as_bytes()).map_err(|_| RANGE)?);
        // Hedged mode: one field element of fresh randomness is RFC 6979's additional data (section 3.6).
        let mut random = Zeroizing::new([0u8; SK]);
        let ad: &[u8] = match rng {
            Some(r) => {
                r.fill(&mut random[..])?;
                &random[..]
            }
            None => &[],
        };
        let h = sha2::Sha256::digest(msg);
        let z = reduced(&h)?;
        let mut dr = d.to_repr();
        let mut nonces = rfc6979::KGenerator::<sha2::Sha256, <NistP256 as Curve>::Uint>::new(
            &dr,
            &h,
            ad,
            &NistP256::ORDER,
        );
        dr.as_mut_slice().zeroize();
        loop {
            let mut kb = Zeroizing::new(FieldBytes::default());
            nonces.fill_next_k(&mut kb);
            let Ok(k) = NonZeroScalar::try_from(&kb[..]) else {
                continue;
            };
            let k = Zeroizing::new(k);
            // R = k x G; r = its x-coordinate mod n; s = (z + r d) / k.
            let point = StaticPrivateKey::from_bytes(&kb[..])
                .map_err(|_| RANGE)?
                .public_key_uncompressed();
            let r = reduced(&point[1..1 + SK])?;
            let k_inv = Zeroizing::new(Invert::invert(&*k));
            let s = **k_inv * (z + (r * **d));
            // Zero r or s (probability about 2^-256): take the next nonce, as the upstream does.
            if let Ok(sig) = UpSig::from_scalars(r, s) {
                return NxSignature::from_bytes(sig.to_bytes().as_slice(), Len::fixed(SIG));
            }
        }
    }

    pub fn verify(pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &NxSignature) -> Result<bool> {
        check("ctx", ctx.len(), 0)?;
        check("pk", pk.len(), PK)?;
        check("sig", sig.len(), SIG)?;
        if pk.as_bytes()[0] != 0x04 {
            return Err(Error::InvalidInput(
                "NIST P-256 public key must be an uncompressed point",
            ));
        }
        let vk = VerifyingKey::<P256>::from_x962_uncompressed(pk.as_bytes())
            .map_err(|_| Error::InvalidInput("NIST P-256 public key is not a valid point"))?;
        UpSig::from_slice(sig.as_bytes())
            .map_err(|_| Error::InvalidInput("NIST P-256 signature r or s out of range"))?;
        Ok(vk.verify::<Sha256>(&[msg], sig.as_bytes()).is_ok())
    }
}

impl Sign for Ecdsa {
    fn sizes(&self) -> Sizes {
        self.slow.sizes()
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
        self.slow.keygen_from_seed(seed)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        #[cfg(all(
            not(miri),
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_os = "windows"))
            )
        ))]
        if fast() {
            return g::keygen(rng);
        }
        self.slow.keygen(rng)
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
            let rng = if self.deterministic { None } else { Some(rng) };
            return g::sign(sk, msg, ctx, rng);
        }
        self.slow.sign(sk, msg, ctx, rng)
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &NxSignature) -> Result<bool> {
        #[cfg(all(
            not(miri),
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_os = "windows"))
            )
        ))]
        if fast() {
            return g::verify(pk, msg, ctx, sig);
        }
        self.slow.verify(pk, msg, ctx, sig)
    }
}

/// Registry constructor. Parameter `deterministic` (0 = hedged RFC 6979, default; 1 = RFC 6979).
pub fn new(params: &Params) -> Result<Box<dyn Sign>> {
    // The ecdsa-p256 crate checks the parameter (0 or 1, anything else is an error).
    let slow = nextssl_algo_ecdsa_p256::new(params)?;
    Ok(Box::new(Ecdsa {
        slow,
        #[cfg(all(
            not(miri),
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_os = "windows"))
            )
        ))]
        deterministic: params.opt_u32("deterministic")? == Some(1),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    use nextssl_core::Value;
    use nextssl_core::{Error, Len};
    use serde_json::Value as J;

    const PK: usize = 65;
    const SK: usize = 32;
    const SIG: usize = 64;
    const SEED: usize = 32;

    const HASH: &str = "SHA2-256";
    const CURVE: &str = "P-256";

    fn unhex(s: &str) -> Vec<u8> {
        let s = if s.len() % 2 == 1 {
            format!("0{s}")
        } else {
            s.to_string()
        };
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hx(v: &J, k: &str) -> Vec<u8> {
        unhex(v[k].as_str().unwrap_or_else(|| panic!("missing {k}")))
    }
    /// Left-pads an ACVP integer to the field size.
    #[allow(dead_code)]
    fn fe(v: &J, k: &str) -> Vec<u8> {
        let b = hx(v, k);
        if b.len() > SK {
            return b; // out-of-range coordinate: keep as is (the key must be rejected)
        }
        let mut out = vec![0u8; SK - b.len()];
        out.extend_from_slice(&b);
        out
    }
    #[allow(dead_code)]
    fn point(v: &J) -> Vec<u8> {
        [&[4u8][..], &fe(v, "qx"), &fe(v, "qy")].concat()
    }
    #[allow(dead_code)]
    fn rs(v: &J) -> Vec<u8> {
        [fe(v, "r"), fe(v, "s")].concat()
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
    /// A valid scalar for every curve (top byte 0, so below n even on P-521).
    fn good(fill: u8) -> Vec<u8> {
        let mut v = vec![fill; SEED];
        v[0] = 0;
        v
    }

    #[test]
    fn wycheproof_p1363() {
        let j: J = serde_json::from_str(include_str!(
            "kat/wycheproof-ecdsa_secp256r1_sha256_p1363_test.json"
        ))
        .unwrap();
        assert_eq!(j["numberOfTests"], 262);
        let (mut valid, mut invalid) = (0, 0);
        for g in j["testGroups"].as_array().unwrap() {
            let key = unhex(g["publicKey"]["uncompressed"].as_str().unwrap());
            for t in g["tests"].as_array().unwrap() {
                let r = alg(false).verify(&pk(&key), &hx(t, "msg"), b"", &sg(&hx(t, "sig")));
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
                    other => panic!("unexpected result {other}"),
                }
            }
        }
        assert_eq!((valid, invalid), (173, 89));
    }

    #[test]
    fn acvp_keygen_and_keyver() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-ecdsa.json")).unwrap();
        let kg = j["keygen"].as_array().unwrap();
        assert!(!kg.is_empty());
        for t in kg {
            let (p, s) = alg(false).keygen_from_seed(&nxseed(&fe(t, "d"))).unwrap();
            assert_eq!(p.as_bytes(), point(t), "keygen tcId {}", t["tcId"]);
            assert_eq!(s.as_bytes(), fe(t, "d"));
        }
        let kv = j["keyver"].as_array().unwrap();
        assert!(!kv.is_empty());
        // A key is acceptable when verification runs (Ok); an invalid point is an error.
        let dummy = sg(&[vec![0u8; SK - 1], vec![1], vec![0u8; SK - 1], vec![1]].concat());
        for t in kv {
            let ok = t["testPassed"].as_bool().unwrap();
            let r = alg(false).verify(&pk(&point(t)), b"m", b"", &dummy);
            assert_eq!(r.is_ok(), ok, "keyver tcId {} ({})", t["tcId"], t["reason"]);
        }
    }

    #[test]
    fn acvp_sigver() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-ecdsa.json")).unwrap();
        let v = j["sigver"].as_array().unwrap();
        assert_eq!(v.len(), 7);
        let (mut pass, mut fail) = (0, 0);
        for t in v {
            let r = alg(false).verify(&pk(&point(t)), &hx(t, "message"), b"", &sg(&rs(t)));
            if t["testPassed"].as_bool().unwrap() {
                assert!(matches!(r, Ok(true)), "should verify, tcId {}", t["tcId"]);
                pass += 1;
            } else {
                assert!(!matches!(r, Ok(true)), "must reject, tcId {}", t["tcId"]);
                fail += 1;
            }
        }
        assert!(v.is_empty() || (pass > 0 && fail > 0));
    }

    #[test]
    fn acvp_siggen_verify_and_deterministic_replay() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-ecdsa.json")).unwrap();
        // Random-k signatures from the NIST generator: they must verify under the given key.
        let g = j["siggen"].as_array().unwrap();
        assert_eq!(g.len(), 10);
        for t in g {
            let r = alg(false).verify(&pk(&point(t)), &hx(t, "message"), b"", &sg(&rs(t)));
            assert!(matches!(r, Ok(true)), "siggen tcId {}", t["tcId"]);
        }
        // RFC 6979 deterministic signatures: exact replay.
        let d = j["detsiggen"].as_array().unwrap();
        assert_eq!(d.len(), 11);
        let mut dry = FixedEntropy::new(&[]);
        for t in d {
            let s = alg(true)
                .sign(&sk(&fe(t, "d")), &hx(t, "message"), b"", &mut dry)
                .unwrap();
            assert_eq!(s.as_bytes(), rs(t), "det sig tcId {}", t["tcId"]);
        }
    }

    #[test]
    fn acvp_file_matches_algorithm() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-ecdsa.json")).unwrap();
        assert_eq!(j["hashAlg"], HASH);
        assert_eq!(j["curve"], CURVE);
    }

    #[test]
    fn sign_verify_roundtrip_both_modes() {
        let (p, s) = alg(false).keygen_from_seed(&nxseed(&good(9))).unwrap();
        let mut dry = FixedEntropy::new(&[]);
        let d1 = alg(true).sign(&s, b"m", b"", &mut dry).unwrap();
        let d2 = alg(true).sign(&s, b"m", b"", &mut dry).unwrap();
        assert_eq!(d1, d2, "deterministic mode never reads the rng");
        let mut r = FixedEntropy::new(&[5u8; SK]);
        let h = alg(false).sign(&s, b"m", b"", &mut r).unwrap();
        assert_eq!(
            r.remaining(),
            0,
            "hedged mode reads exactly one field element"
        );
        assert_ne!(h, d1);
        for sig in [&d1, &h] {
            assert!(alg(false).verify(&p, b"m", b"", sig).unwrap());
            assert!(!alg(false).verify(&p, b"x", b"", sig).unwrap());
        }
        let mut empty = FixedEntropy::new(&[]);
        assert!(matches!(
            alg(false).sign(&s, b"m", b"", &mut empty),
            Err(Error::EntropyFailure(_))
        ));
        // keygen() with an exhausted source is an error, not a key.
        assert!(alg(false).keygen(&mut empty).is_err());
    }

    #[test]
    fn validation() {
        let a = alg(true);
        let (p, s) = a.keygen_from_seed(&nxseed(&good(1))).unwrap();
        let mut rng = FixedEntropy::new(&[]);
        let sig = a.sign(&s, b"m", b"", &mut rng).unwrap();
        let bad_len = |r: Result<()>| matches!(r, Err(Error::InvalidLength { .. }));
        let bad_in = |r: Result<()>| matches!(r, Err(Error::InvalidInput(_)));
        assert!(bad_len(a.sign(&s, b"m", b"ctx", &mut rng).map(|_| ())));
        assert!(bad_len(a.verify(&p, b"m", b"ctx", &sig).map(|_| ())));
        assert!(bad_len(
            a.sign(&sk(&[1u8; SK - 1]), b"m", b"", &mut rng).map(|_| ())
        ));
        assert!(bad_len(
            a.keygen_from_seed(&nxseed(&[1u8; SEED + 1])).map(|_| ())
        ));
        assert!(bad_len(
            a.verify(&pk(&p.as_bytes()[1..]), b"m", b"", &sig)
                .map(|_| ())
        ));
        assert!(bad_len(
            a.verify(&p, b"m", b"", &sg(&sig.as_bytes()[1..]))
                .map(|_| ())
        ));
        // zero scalar and scalar >= n are errors, never keys.
        assert!(bad_in(
            a.keygen_from_seed(&nxseed(&[0u8; SEED])).map(|_| ())
        ));
        assert!(bad_in(
            a.keygen_from_seed(&nxseed(&[0xFFu8; SEED])).map(|_| ())
        ));
        assert!(bad_in(
            a.sign(&sk(&[0u8; SK]), b"m", b"", &mut rng).map(|_| ())
        ));
        // not a point / compressed tag
        let mut nop = p.as_bytes().to_vec();
        nop[PK - 1] ^= 1;
        assert!(bad_in(a.verify(&pk(&nop), b"m", b"", &sig).map(|_| ())));
        let mut comp = p.as_bytes().to_vec();
        comp[0] = 2;
        assert!(bad_in(a.verify(&pk(&comp), b"m", b"", &sig).map(|_| ())));
        // r = 0 is malformed
        let mut zero_r = sig.as_bytes().to_vec();
        zero_r[..SK].fill(0);
        assert!(bad_in(a.verify(&p, b"m", b"", &sg(&zero_r)).map(|_| ())));
        assert!(matches!(
            new(&Params::new().with("deterministic", Value::U32(2))),
            Err(Error::ParamOutOfRange(_))
        ));
        let mut flipped = sig.as_bytes().to_vec();
        flipped[SIG - 1] ^= 1;
        assert!(!matches!(a.verify(&p, b"m", b"", &sg(&flipped)), Ok(true)));
    }

    /// Keys, deterministic and hedged signatures equal those of the ecdsa-p256 crate byte for byte, and both give
    /// the same answer for altered signatures and messages.
    #[test]
    fn matches_reference() {
        let reference = |det: bool| {
            let p = Params::new().with("deterministic", Value::U32(det as u32));
            nextssl_algo_ecdsa_p256::new(&p).unwrap()
        };
        // Fresh keys from the same entropy, the first draw (all ones) out of range.
        let draws = [[0xffu8; SK], [0x17; SK]].concat();
        let a = alg(true).keygen(&mut FixedEntropy::new(&draws));
        let b = reference(true).keygen(&mut FixedEntropy::new(&draws));
        let ((pa, ka), (pb, kb)) = (a.unwrap(), b.unwrap());
        assert_eq!(pa, pb);
        assert_eq!(ka.as_bytes(), kb.as_bytes());
        for i in 0..24u8 {
            let mut seed: Vec<u8> = (0..SEED as u32)
                .map(|j| (j * 29 + i as u32 * 71 + 5) as u8)
                .collect();
            seed[0] &= 0x7f;
            let msg: Vec<u8> = (0..i as usize * 13).map(|j| (j * 7) as u8 ^ i).collect();
            let (p, s) = alg(true).keygen_from_seed(&nxseed(&seed)).unwrap();
            let (rp, rs) = reference(true).keygen_from_seed(&nxseed(&seed)).unwrap();
            assert_eq!((p.as_bytes(), s.as_bytes()), (rp.as_bytes(), rs.as_bytes()));
            for det in [true, false] {
                let random = [i.wrapping_mul(91) ^ 0x5a; SK];
                let mut e1 = FixedEntropy::new(&random);
                let mut e2 = FixedEntropy::new(&random);
                let a = alg(det).sign(&s, &msg, b"", &mut e1).unwrap();
                let b = reference(det).sign(&s, &msg, b"", &mut e2).unwrap();
                assert_eq!(a, b, "deterministic {det}, case {i}");
                assert!(alg(det).verify(&p, &msg, b"", &a).unwrap());
                let mut bad = a.as_bytes().to_vec();
                bad[i as usize] ^= 1;
                for alt in [&bad[..], a.as_bytes()] {
                    for m in [&msg[..], b"another message"] {
                        let x = alg(det).verify(&p, m, b"", &sg(alt));
                        let y = reference(det).verify(&p, m, b"", &sg(alt));
                        assert_eq!(matches!(x, Ok(true)), matches!(y, Ok(true)));
                        assert_eq!(x.is_err(), y.is_err());
                    }
                }
            }
        }
    }
}
