//! Half-aggregation of BIP 340 signatures (cross-input aggregation), with BIP 340 signing. The scheme steps follow
//! BlockstreamResearch/cross-input-aggregation commit e44d77807fd9, hacspec-halfagg; the big-number or group arithmetic
//! is the crate named in algo.toml. `aggregate` makes one signature of n + 1 numbers from n BIP 340 signatures,
//! `verify_aggregate` checks it; an aggregate of one signature is that signature.

use k256::elliptic_curve::group::GroupEncoding;
use k256::elliptic_curve::{ops::Reduce, PrimeField};
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::{Digest, Sha256};

const PK: Len = Len::fixed(32);
const SK: Len = Len::fixed(32);
const SIG: Len = Len::fixed(64);
const CTX: Len = Len::fixed(0);
/// The tagged hash of BIP 340.
fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let t = Sha256::digest(tag);
    let mut h = Sha256::new_with_prefix(t);
    h.update(t);
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// A tagged hash as a number modulo the group order.
fn hashed(tag: &str, parts: &[&[u8]]) -> Scalar {
    <Scalar as Reduce<FieldBytes>>::reduce(&tagged(tag, parts).into())
}

/// A compressed point, not the identity.
fn point(b: &[u8]) -> Result<ProjectivePoint> {
    let bad = Error::InvalidInput("not a point");
    let Ok(b) = <[u8; 33]>::try_from(b) else {
        return Err(bad);
    };
    match Option::<AffinePoint>::from(AffinePoint::from_bytes(&b.into())) {
        Some(p) if b[0] != 0 => Ok(p.into()),
        _ => Err(bad),
    }
}

/// The point with this x and an even y.
fn lift(x: &[u8]) -> Result<ProjectivePoint> {
    point(&[&[2], x].concat())
}

/// Compressed point; the identity is 33 zero bytes.
fn enc(p: &ProjectivePoint) -> [u8; 33] {
    p.to_affine().to_bytes().into()
}

/// A number below the group order, big-endian.
fn number(b: &[u8]) -> Result<Scalar> {
    let bad = Error::InvalidInput("not a number below the group order");
    let Ok(b) = <[u8; 32]>::try_from(b) else {
        return Err(bad);
    };
    Option::from(Scalar::from_repr(b.into())).ok_or(bad)
}

/// A private key: a number that is not zero.
fn secret(b: &[u8]) -> Result<Scalar> {
    match number(b)? {
        s if s == Scalar::ZERO => Err(Error::InvalidInput("the private key is zero")),
        s => Ok(s),
    }
}

/// 1 or -1: the sign that makes the y of an encoded point even.
fn flip(p: &[u8; 33]) -> Scalar {
    if p[0] == 3 {
        -Scalar::ONE
    } else {
        Scalar::ONE
    }
}

/// Verification of BIP 340.
pub fn schnorr_verify(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let p = lift(key)?;
    Len::fixed(64).check("sig", sig.len())?;
    let (Ok(r), Ok(s)) = (lift(&sig[..32]), number(&sig[32..])) else {
        return Ok(false);
    };
    let e = hashed("BIP0340/challenge", &[&sig[..32], key, msg]);
    Ok(ProjectivePoint::GENERATOR * s == r + p * e)
}

/// Signs with the auxiliary random bytes given.
fn schnorr_sign(sk: &[u8], msg: &[u8], aux: &[u8; 32]) -> Result<Vec<u8>> {
    let d = secret(sk)?;
    let p = enc(&(ProjectivePoint::GENERATOR * d));
    let d = Zeroizing::new(d * flip(&p));
    let mut t = Zeroizing::new(tagged("BIP0340/aux", &[aux]));
    t.iter_mut().zip(d.to_bytes()).for_each(|(t, d)| *t ^= d);
    let k = Zeroizing::new(hashed("BIP0340/nonce", &[&t[..], &p[1..], msg]));
    if *k == Scalar::ZERO {
        return Err(Error::Backend("zero nonce"));
    }
    let r = enc(&(ProjectivePoint::GENERATOR * *k));
    let e = hashed("BIP0340/challenge", &[&r[1..], &p[1..], msg]);
    let s = *k * flip(&r) + e * *d;
    Ok([&r[1..], &s.to_bytes()[..]].concat())
}

/// The factor of signature `i`: the hash of everything up to it, and 1 for the first.
fn randomizer(i: usize, seen: &[u8]) -> Scalar {
    if i == 0 {
        Scalar::ONE
    } else {
        hashed("HalfAgg/randomizer", &[seen])
    }
}

fn agg_len(n: usize) -> Result<usize> {
    if n > 0xffff {
        return Err(Error::InvalidInput("too many signatures"));
    }
    Ok(32 * (n + 1))
}

/// IncAggregate: adds BIP 340 signatures (`key, message, signature`) to an aggregate over `old`. An empty
/// aggregate is 32 zero bytes. The input signatures are not checked.
pub fn aggregate(
    agg: &[u8],
    old: &[(&[u8], &[u8; 32])],
    new: &[(&[u8], &[u8; 32], &[u8])],
) -> Result<Vec<u8>> {
    agg_len(old.len() + new.len())?;
    Len::fixed(agg_len(old.len())?).check("agg", agg.len())?;
    let (rs, s) = agg.split_at(32 * old.len());
    let (mut out, mut s, mut seen) = (rs.to_vec(), number(s)?, Vec::new());
    for ((k, m), r) in old.iter().zip(rs.chunks(32)) {
        Len::fixed(32).check("key", k.len())?;
        [r, k, &m[..]]
            .iter()
            .for_each(|p| seen.extend_from_slice(p));
    }
    for (i, (k, m, sig)) in new.iter().enumerate() {
        Len::fixed(32).check("key", k.len())?;
        Len::fixed(64).check("sig", sig.len())?;
        [&sig[..32], k, &m[..]]
            .iter()
            .for_each(|p| seen.extend_from_slice(p));
        s += randomizer(old.len() + i, &seen) * number(&sig[32..])?;
        out.extend_from_slice(&sig[..32]);
    }
    out.extend_from_slice(&s.to_bytes());
    Ok(out)
}

/// VerifyAggregate.
pub fn verify_aggregate(agg: &[u8], all: &[(&[u8], &[u8; 32])]) -> Result<bool> {
    if agg.len() != agg_len(all.len())? {
        return Ok(false);
    }
    let (rs, s) = agg.split_at(32 * all.len());
    let Ok(s) = number(s) else { return Ok(false) };
    let (mut sum, mut seen) = (ProjectivePoint::IDENTITY, Vec::new());
    for (i, ((k, m), r)) in all.iter().zip(rs.chunks(32)).enumerate() {
        let p = lift(k)?;
        let Ok(point) = lift(r) else { return Ok(false) };
        [r, k, &m[..]]
            .iter()
            .for_each(|p| seen.extend_from_slice(p));
        let e = hashed("BIP0340/challenge", &[r, k, &m[..]]);
        sum += (point + p * e) * randomizer(i, &seen);
    }
    Ok(ProjectivePoint::GENERATOR * s == sum)
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let mut sk = Zeroizing::new([0u8; 32]);
    rng.fill(&mut sk[..])?;
    let p = enc(&(ProjectivePoint::GENERATOR * secret(&sk[..])?));
    Ok((p[1..].to_vec(), Zeroizing::new(sk.to_vec())))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let mut aux = [0u8; 32];
    rng.fill(&mut aux)?;
    schnorr_sign(sk, msg, &aux)
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    schnorr_verify(pk, msg, sig)
}

struct S;

impl Sign for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            sig: Some(SIG),
            seed: Some(Len::fixed(0)),
            ctx: Some(CTX),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let (pk, sk) = generate(rng)?;
        Ok((
            PublicKey::from_bytes(&pk, PK)?,
            PrivateKey::from_bytes(&sk, SK)?,
        ))
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        SK.check("sk", sk.len())?;
        CTX.check("ctx", ctx.len())?;
        Signature::from_vec(sign(sk.as_bytes(), msg, rng)?, SIG)
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        PK.check("pk", pk.len())?;
        SIG.check("sig", sig.len())?;
        CTX.check("ctx", ctx.len())?;
        verify(pk.as_bytes(), msg, sig.as_bytes())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A deterministic stream of any length (test only).
    struct Stream(u64);
    impl EntropySource for Stream {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for o in out {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *o = (self.0 >> 56) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let (pk, msg) = (unhex(&v["pk_hex"]), unhex(&v["msg_hex"]));
            assert!(
                verify(&pk, &msg, &unhex(&v["sig_hex"])).unwrap(),
                "{}",
                v["id"]
            );
            let sig = sign(&unhex(&v["sk_hex"]), &msg, &mut Stream(4)).unwrap();
            assert!(verify(&pk, &msg, &sig).unwrap(), "{}", v["id"]);
        }
    }

    #[test]
    fn round_trip() {
        let (pk, sk) = S.keygen(&mut Stream(5)).unwrap();
        let mut sig = S
            .sign(&sk, b"message", &[], &mut Stream(6))
            .unwrap()
            .as_bytes()
            .to_vec();
        assert!(verify(pk.as_bytes(), b"message", &sig).unwrap());
        assert!(!verify(pk.as_bytes(), b"massage", &sig).unwrap());
        for i in [0, sig.len() / 2, sig.len() - 1] {
            sig[i] ^= 1;
            assert!(
                !verify(pk.as_bytes(), b"message", &sig).unwrap_or(false),
                "byte {i}"
            );
            sig[i] ^= 1;
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The vectors of the draft: keys 1.. and 4.., messages 2.. and 5.., auxiliary bytes 3.. and 6...
    #[test]
    fn draft_vectors() {
        let one = |k: u8, m: u8, a: u8| schnorr_sign(&[k; 32], &[m; 32], &[a; 32]).unwrap();
        let (k1, k2) = (
            hex("1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f"),
            hex("462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b"),
        );
        let (s1, s2) = (one(1, 2, 3), one(4, 5, 6));
        let zero = [0; 32];
        assert!(verify_aggregate(&zero, &[]).unwrap());
        let a1 = aggregate(&zero, &[], &[(&k1, &[2; 32], &s1)]).unwrap();
        assert_eq!(a1, hex("b070aafcea439a4f6f1bbfc2eb66d29d24b0cab74d6b745c3cfb009cc8fe4aa80e066c34819936549ff49b6fd4d41edfc401a367b87ddd59fee38177961c225f"));
        let a2 = aggregate(&zero, &[], &[(&k1, &[2; 32], &s1), (&k2, &[5; 32], &s2)]).unwrap();
        assert_eq!(a2, hex("b070aafcea439a4f6f1bbfc2eb66d29d24b0cab74d6b745c3cfb009cc8fe4aa8a3afbdb45a6a34bf7c8c00f1b6d7e7d375b54540f13716c87b62e51e2f4f22ffbf8913ec53226a34892d60252a7052614ca79ae939986828d81d2311957371ad"));
        assert_eq!(
            aggregate(&a1, &[(&k1, &[2; 32])], &[(&k2, &[5; 32], &s2)]).unwrap(),
            a2
        );
        assert!(verify_aggregate(&a2, &[(&k1, &[2; 32]), (&k2, &[5; 32])]).unwrap());
        assert!(!verify_aggregate(&a2, &[(&k2, &[5; 32]), (&k1, &[2; 32])]).unwrap());
        assert!(!verify_aggregate(&a2, &[(&k1, &[2; 32]), (&k2, &[6; 32])]).unwrap());
        assert!(!verify_aggregate(&a1, &[(&k1, &[2; 32]), (&k2, &[5; 32])]).unwrap());
    }
}
