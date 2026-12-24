//! Cramer-Damgard-Schoenmakers proof of partial knowledge: one of n discrete logarithms (OR proof). The scheme steps
//! follow cryptobiu/libscapi commit 1f70a8854850, SigmaProtocolOR; the big-number or group arithmetic is the crate
//! named in algo.toml. Group: ristretto255, hash: SHA-512. Statement X_1 .. X_n (2 to 64), witness position and
//! logarithm, proof (c_i, s_i).

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-zk-sigma-cramer-damgard-schoenmakers-v1";
/// Most statements in one proof.
const MAX: usize = 64;

fn points(b: &[u8]) -> Result<Vec<RistrettoPoint>> {
    if b.len() % 32 != 0 || !(2..=MAX).contains(&(b.len() / 32)) {
        return Err(Error::InvalidInput(
            "the statement has 2 to 64 group elements",
        ));
    }
    b.chunks(32).map(point).collect()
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
/// Decodes consecutive scalars; None when one is not canonical.
fn scalars(b: &[u8]) -> Option<Vec<Scalar>> {
    b.chunks(32).map(|c| scalar(c).ok()).collect()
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
    let keys = points(statement)?;
    Len::fixed(33).check("witness", witness.len())?;
    let (at, x) = (usize::from(witness[0]), scalar(&witness[1..])?);
    if keys.get(at) != Some(&RistrettoPoint::mul_base(&x)) {
        return Err(Error::InvalidInput(
            "the witness does not match the statement",
        ));
    }
    let k = draw(rng)?;
    let (mut cs, mut r, mut sum) = (Vec::new(), Vec::new(), Scalar::ZERO);
    for (i, key) in keys.iter().enumerate() {
        let (c, s) = (draw(rng)?, draw(rng)?);
        let t = if i == at {
            RistrettoPoint::mul_base(&k)
        } else {
            sum += c;
            RistrettoPoint::mul_base(&s) - key * c
        };
        r.extend_from_slice(&enc(&t));
        cs.push([c, s]);
    }
    let c = challenge(&[statement, &r]) - sum;
    cs[at] = [c, k + c * x];
    Ok(cs.concat().iter().flat_map(|s| s.to_bytes()).collect())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    Len::fixed(0).check("setup", setup.len())?;
    let keys = points(statement)?;
    Len::fixed(64 * keys.len()).check("proof", proof.len())?;
    let Some(cs) = scalars(proof) else {
        return Ok(false);
    };
    let mut r = Vec::new();
    for (key, cs) in keys.iter().zip(cs.chunks(2)) {
        r.extend_from_slice(&enc(&(RistrettoPoint::mul_base(&cs[1]) - key * cs[0])));
    }
    Ok(challenge(&[statement, &r]) == cs.iter().step_by(2).sum::<Scalar>())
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
