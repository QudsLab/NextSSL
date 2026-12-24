//! Pedersen commitment over secp256k1 with the generator H of libsecp256k1-zkp. The scheme steps follow
//! BlockstreamResearch/secp256k1-zkp commit a2c9ab39ce61, src/modules/generator; the big-number or group arithmetic is
//! the crate named in algo.toml. Interface: the statement is the message, the witness is empty, `prove` returns the
//! commitment followed by the opening, and `verify` opens it. Perfectly hiding, computationally binding.

use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::elliptic_curve::{ops::Reduce, PrimeField};
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, Sec1Point};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha256};

/// H: the point with even y whose x is SHA-256 of the uncompressed base point, as in libsecp256k1-zkp.
fn generator() -> Result<ProjectivePoint> {
    let g = AffinePoint::GENERATOR.to_sec1_point(false);
    let x = Sha256::digest(g.as_bytes());
    decode(&[&[2u8], &x[..]].concat())
}

fn decode(b: &[u8]) -> Result<ProjectivePoint> {
    Sec1Point::from_bytes(b)
        .ok()
        .and_then(|p| Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&p)))
        .map(ProjectivePoint::from)
        .ok_or(Error::InvalidInput("not a point"))
}

/// v G + r H, compressed, with v the hash of the message modulo the group order.
fn commit(msg: &[u8], r: &Scalar) -> Result<Vec<u8>> {
    let v = <Scalar as Reduce<FieldBytes>>::reduce(&Sha256::digest(msg));
    let c = ProjectivePoint::GENERATOR * v + generator()? * r;
    Ok(c.to_affine().to_sec1_point(true).as_bytes().to_vec())
}

fn scalar(b: &[u8]) -> Option<Scalar> {
    let b = <[u8; 32]>::try_from(b).ok()?;
    Option::from(Scalar::from_repr(b.into()))
}

fn setup(_rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    Ok(Vec::new())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    Len::fixed(0).check("setup", setup.len())?;
    Len::fixed(0).check("witness", witness.len())?;
    let mut b = Zeroizing::new([0u8; 32]);
    for _ in 0..100 {
        rng.fill(&mut b[..])?;
        if let Some(r) = scalar(&b[..]) {
            let mut c = commit(statement, &r)?;
            c.extend_from_slice(&b[..]);
            return Ok(c);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable scalar",
    ))
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    Len::fixed(0).check("setup", setup.len())?;
    Len::fixed(65).check("proof", proof.len())?;
    let Some(r) = scalar(&proof[33..]) else {
        return Ok(false);
    };
    Ok(commit(statement, &r)? == proof[..33])
}

struct S;

impl Zk for S {
    fn setup(&self, params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
        Len::fixed(0).check("params", params.len())?;
        setup(rng)
    }

    fn prove(
        &self,
        setup: &[u8],
        statement: &[u8],
        witness: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        prove(setup, statement, witness, rng)
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        verify(setup, statement, proof)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Zk>> {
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
            let [p, st, w, proof] =
                ["setup_hex", "statement_hex", "witness_hex", "proof_hex"].map(|k| unhex(&v[k]));
            assert!(verify(&p, &st, &proof).unwrap(), "{}", v["id"]);
            let mut mine = prove(&p, &st, &w, &mut Stream(3)).unwrap();
            assert!(verify(&p, &st, &mine).unwrap(), "{}", v["id"]);
            for i in [0, mine.len() / 2, mine.len() - 1] {
                mine[i] ^= 1;
                assert!(
                    !verify(&p, &st, &mine).unwrap_or(false),
                    "{} byte {i}",
                    v["id"]
                );
                mine[i] ^= 1;
            }
            assert!(!verify(&p, &st, &mine[1..]).unwrap_or(false));
            let mut other = st.clone();
            if let Some(b) = other.last_mut() {
                *b ^= 1;
                assert!(!verify(&p, &other, &mine).unwrap_or(false));
            }
        }
    }

    #[test]
    fn setup_works() {
        assert!(setup(&mut Stream(8)).is_ok());
        assert!(!verify(&setup(&mut Stream(8)).unwrap(), &[7; 40], &[9; 77]).unwrap_or(false));
    }
}
