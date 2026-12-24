//! Abe-Okamoto partially blind signature (CRYPTO 2000). The scheme steps follow JHUISI/charm commit bf613cc70f9d,
//! charm/schemes/protocol_ao00.py; the big-number or group arithmetic is the crate named in algo.toml. Group:
//! ristretto255, hash: SHA-512. `sign` runs the signer and the user in one call; the public functions are the single
//! moves of the protocol. The context is the public part that both sides agree on.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::{Digest, Sha512};

const PK: Len = Len::fixed(32);
const SK: Len = Len::fixed(32);
const SIG: Len = Len::fixed(128);
const CTX: Len = Len::range(0, 255);
/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-sign-blind-abe-okamoto-v1";

/// The signer's secrets of one session: u, s, d.
pub struct Session([Scalar; 3]);

/// Signer, move 1: the commitments a and b for the public part `info`.
pub fn commit(info: &[u8], rng: &mut dyn EntropySource) -> Result<(Session, [RistrettoPoint; 2])> {
    let [u, s, d] = [draw(rng)?, draw(rng)?, draw(rng)?];
    let b = RistrettoPoint::mul_base(&s) + to_group(&[info]) * d;
    Ok((Session([u, s, d]), [RistrettoPoint::mul_base(&u), b]))
}

/// User, move 2: the blinded challenge and the four blinding factors.
pub fn blind(
    x: &RistrettoPoint,
    info: &[u8],
    ab: &[RistrettoPoint; 2],
    msg: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<(Scalar, [Scalar; 4])> {
    let t = [draw(rng)?, draw(rng)?, draw(rng)?, draw(rng)?];
    let z = to_group(&[info]);
    let a = ab[0] + RistrettoPoint::mul_base(&t[0]) + x * t[1];
    let b = ab[1] + RistrettoPoint::mul_base(&t[2]) + z * t[3];
    let e = challenge(&[&enc(&a), &enc(&b), &enc(&z), msg]);
    Ok((e - t[1] - t[3], t))
}

/// Signer, move 3: r, c, s, d.
pub fn answer(x: &Scalar, session: Session, e: &Scalar) -> [Scalar; 4] {
    let [u, s, d] = session.0;
    let c = e - d;
    [u - c * x, c, s, d]
}

/// Decodes a group element (canonical encodings only).
fn point(b: &[u8]) -> Result<RistrettoPoint> {
    CompressedRistretto::from_slice(b)
        .ok()
        .and_then(|p| p.decompress())
        .ok_or(Error::InvalidInput("not a ristretto255 element"))
}
fn enc(p: &RistrettoPoint) -> [u8; 32] {
    p.compress().to_bytes()
}
/// Decodes a scalar below the group order.
fn scalar(b: &[u8]) -> Result<Scalar> {
    <[u8; 32]>::try_from(b)
        .ok()
        .and_then(|b| Option::from(Scalar::from_canonical_bytes(b)))
        .ok_or(Error::InvalidInput("not a scalar below the group order"))
}
/// A uniform non-zero scalar.
fn draw(rng: &mut dyn EntropySource) -> Result<Scalar> {
    let mut b = Zeroizing::new([0u8; 64]);
    for _ in 0..100 {
        rng.fill(&mut b[..])?;
        let s = Scalar::from_bytes_mod_order_wide(&b);
        if s != Scalar::ZERO {
            return Ok(s);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable scalar",
    ))
}
/// SHA-512(LABEL || parts) as a scalar.
fn challenge(parts: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new_with_prefix(LABEL);
    for p in parts {
        h.update(p);
    }
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
}
/// SHA-512(LABEL || "-group" || parts) as a group element of unknown logarithm.
fn to_group(parts: &[&[u8]]) -> RistrettoPoint {
    let mut h = Sha512::new_with_prefix(LABEL);
    h.update(b"-group");
    for p in parts {
        h.update(p);
    }
    RistrettoPoint::from_uniform_bytes(&h.finalize().into())
}
/// Decodes consecutive scalars; None when one is not canonical.
fn scalars(b: &[u8]) -> Option<Vec<Scalar>> {
    b.chunks(32).map(|c| scalar(c).ok()).collect()
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let x = draw(rng)?;
    Ok((
        enc(&RistrettoPoint::mul_base(&x)).to_vec(),
        Zeroizing::new(x.to_bytes().to_vec()),
    ))
}

fn sign(sk: &[u8], msg: &[u8], ctx: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let x = scalar(sk)?;
    let (session, ab) = commit(ctx, rng)?;
    let (e, t) = blind(&RistrettoPoint::mul_base(&x), ctx, &ab, msg, rng)?;
    let a = answer(&x, session, &e);
    let mut sig = Vec::with_capacity(128);
    for (a, t) in a.iter().zip(&t) {
        sig.extend_from_slice(&(a + t).to_bytes());
    }
    Ok(sig)
}

fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<bool> {
    let x = point(pk)?;
    let Some(s) = scalars(sig) else {
        return Ok(false);
    };
    let z = to_group(&[ctx]);
    let a = RistrettoPoint::mul_base(&s[0]) + x * s[1];
    let b = RistrettoPoint::mul_base(&s[2]) + z * s[3];
    Ok(challenge(&[&enc(&a), &enc(&b), &enc(&z), msg]) == s[1] + s[3])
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
        Signature::from_vec(sign(sk.as_bytes(), msg, ctx, rng)?, SIG)
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        PK.check("pk", pk.len())?;
        SIG.check("sig", sig.len())?;
        CTX.check("ctx", ctx.len())?;
        verify(pk.as_bytes(), msg, ctx, sig.as_bytes())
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
                verify(&pk, &msg, &unhex(&v["ctx_hex"]), &unhex(&v["sig_hex"])).unwrap(),
                "{}",
                v["id"]
            );
            let sig = sign(
                &unhex(&v["sk_hex"]),
                &msg,
                &unhex(&v["ctx_hex"]),
                &mut Stream(4),
            )
            .unwrap();
            assert!(
                verify(&pk, &msg, &unhex(&v["ctx_hex"]), &sig).unwrap(),
                "{}",
                v["id"]
            );
        }
    }

    #[test]
    fn round_trip() {
        let (pk, sk) = S.keygen(&mut Stream(5)).unwrap();
        let mut sig = S
            .sign(&sk, b"message", b"info", &mut Stream(6))
            .unwrap()
            .as_bytes()
            .to_vec();
        assert!(verify(pk.as_bytes(), b"message", b"info", &sig).unwrap());
        assert!(!verify(pk.as_bytes(), b"massage", b"info", &sig).unwrap());
        for i in [0, sig.len() / 2, sig.len() - 1] {
            sig[i] ^= 1;
            assert!(
                !verify(pk.as_bytes(), b"message", b"info", &sig).unwrap_or(false),
                "byte {i}"
            );
            sig[i] ^= 1;
        }
    }
}
