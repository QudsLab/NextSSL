//! Bulletproofs++ range proof (reciprocal argument) for one 64-bit value over secp256k1. All protocol code is the crate
//! `bp-pp` 0.1.1, kept in `upstream/`; the 49 generators come from RFC 9380 hashing to the curve, so there is no trusted setup.
//! Statement: compressed commitment V = value * G + blinding * H0. Witness: value (8 bytes, little endian) and blinding
//! (32 bytes, big endian). The proof has a fixed length. Not constant time.

use k256::elliptic_curve::group::GroupEncoding;
use k256::elliptic_curve::hash2curve::{ExpandMsgXmd, GroupDigest};
use k256::elliptic_curve::PrimeField;
use k256::{ProjectivePoint, Scalar, Secp256k1};
use merlin::Transcript;
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use rand_core::{CryptoRng, RngCore};
use sha2::Sha256;

#[allow(clippy::all, dead_code, non_snake_case, unused_imports)]
#[rustfmt::skip]
#[path = "upstream/src/circuit.rs"]
mod circuit;

#[allow(clippy::all, dead_code, non_snake_case, unused_imports)]
#[rustfmt::skip]
mod range_proof {
    #[path = "../upstream/src/range_proof/reciprocal.rs"]
    pub mod reciprocal;
    #[path = "../upstream/src/range_proof/u64_proof.rs"]
    pub mod u64_proof;
}

#[allow(clippy::all, dead_code, non_snake_case, unused_imports)]
#[rustfmt::skip]
#[path = "upstream/src/transcript.rs"]
mod transcript;

#[allow(clippy::all, dead_code, non_snake_case, unused_imports)]
#[rustfmt::skip]
#[path = "upstream/src/util.rs"]
mod util;

#[allow(clippy::all, dead_code, non_snake_case, unused_imports)]
#[rustfmt::skip]
#[path = "upstream/src/wnla.rs"]
mod wnla;

use range_proof::{reciprocal::Proof, u64_proof::U64RangeProofProtocol};

const LABEL: &[u8] = b"nextssl-bulletproofs-plusplus-v1";
const POINT: usize = 33;
/// Points of r and x of one proof: the argument halves its vectors this many times.
const ROUNDS: usize = 4;
/// Scalars left at the end, for l and n.
const LAST: (usize, usize) = (2, 1);
const PROOF: usize = (5 + 2 * ROUNDS) * POINT + (LAST.0 + LAST.1) * 32;

/// Bridges nextssl's `EntropySource` to rand_core 0.6. The upstream traits are infallible, so a failing
/// source aborts the operation with a panic that `with_rng` turns into `Error::EntropyFailure`; zeros are never used.
struct Rng<'a> {
    src: &'a mut dyn EntropySource,
    failed: bool,
}
impl Rng<'_> {
    fn fill(&mut self, dst: &mut [u8]) {
        if self.src.fill(dst).is_err() {
            self.failed = true;
            panic!("entropy source failed");
        }
    }
}
impl RngCore for Rng<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.fill(dst);
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), rand_core::Error> {
        self.fill(dst);
        Ok(())
    }
}
impl CryptoRng for Rng<'_> {}

/// Runs `f` with an upstream-compatible RNG drawing from `src`.
fn with_rng<T>(src: &mut dyn EntropySource, f: impl FnOnce(&mut Rng<'_>) -> T) -> Result<T> {
    let mut r = Rng { src, failed: false };
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut r)));
    match out {
        Ok(v) if !r.failed => Ok(v),
        _ if r.failed => Err(Error::EntropyFailure("entropy source failed")),
        _ => Err(Error::Backend("panic inside the upstream crate")),
    }
}

fn generators() -> Result<U64RangeProofProtocol> {
    let hash = |i: u8| {
        Secp256k1::hash_from_bytes::<ExpandMsgXmd<Sha256>>(&[&[i]], &[LABEL])
            .map_err(|_| Error::Backend("hash to curve"))
    };
    let all = (0..49).map(hash).collect::<Result<Vec<_>>>()?;
    Ok(U64RangeProofProtocol {
        g: all[0],
        g_vec: all[1..17].to_vec(),
        h_vec: all[17..].to_vec(),
    })
}

fn scalar(b: &[u8]) -> Result<Scalar> {
    let b: [u8; 32] = b
        .try_into()
        .map_err(|_| Error::InvalidInput("a scalar has 32 bytes"))?;
    Option::from(Scalar::from_repr(b.into())).ok_or(Error::InvalidInput("a scalar is not reduced"))
}

fn point(b: &[u8]) -> Result<ProjectivePoint> {
    let b: [u8; POINT] = b
        .try_into()
        .map_err(|_| Error::InvalidInput("a point has 33 bytes"))?;
    Option::from(ProjectivePoint::from_bytes(&b.into()))
        .ok_or(Error::InvalidInput("not a point of the curve"))
}

fn encode(p: &Proof) -> Result<Vec<u8>> {
    let c = &p.circuit_proof;
    if (c.r.len(), c.x.len(), c.l.len(), c.n.len()) != (ROUNDS, ROUNDS, LAST.0, LAST.1) {
        return Err(Error::Backend("unexpected shape of the proof"));
    }
    let mut o = Vec::with_capacity(PROOF);
    for q in [&p.r, &c.c_l, &c.c_r, &c.c_o, &c.c_s]
        .into_iter()
        .chain(&c.r)
        .chain(&c.x)
    {
        o.extend_from_slice(&q.to_bytes());
    }
    c.l.iter()
        .chain(&c.n)
        .for_each(|s| o.extend_from_slice(&s.to_repr()));
    Ok(o)
}

fn decode(b: &[u8]) -> Result<Proof> {
    Len::fixed(PROOF).check("proof", b.len())?;
    let (p, s) = b.split_at((5 + 2 * ROUNDS) * POINT);
    let p = p.chunks(POINT).map(point).collect::<Result<Vec<_>>>()?;
    let s = s.chunks(32).map(scalar).collect::<Result<Vec<_>>>()?;
    let circuit_proof = circuit::Proof {
        c_l: p[1],
        c_r: p[2],
        c_o: p[3],
        c_s: p[4],
        r: p[5..5 + ROUNDS].to_vec(),
        x: p[5 + ROUNDS..].to_vec(),
        l: s[..LAST.0].to_vec(),
        n: s[LAST.0..].to_vec(),
    };
    Ok(Proof {
        circuit_proof,
        r: p[0],
    })
}

struct Alg;

impl Zk for Alg {
    fn setup(&self, params: &[u8], _rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
        Len::fixed(0).check("params", params.len())?;
        Ok(Vec::new())
    }

    fn prove(
        &self,
        setup: &[u8],
        statement: &[u8],
        witness: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        Len::fixed(0).check("setup", setup.len())?;
        Len::fixed(40).check("witness", witness.len())?;
        let value = witness[..8]
            .iter()
            .rev()
            .fold(0u64, |v, b| v << 8 | u64::from(*b));
        let blinding = Zeroizing::new(scalar(&witness[8..])?);
        let g = generators()?;
        if g.commit_value(value, &blinding) != point(statement)? {
            return Err(Error::InvalidInput(
                "the statement is not the commitment of the witness",
            ));
        }
        let mut t = Transcript::new(LABEL);
        encode(&with_rng(rng, |r| g.prove(value, &blinding, &mut t, r))?)
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        Len::fixed(0).check("setup", setup.len())?;
        let (v, proof, g) = (point(statement)?, decode(proof)?, generators()?);
        // the crate unwraps when a challenge has no inverse
        std::panic::catch_unwind(|| g.verify(&v, proof, &mut Transcript::new(LABEL)))
            .map_err(|_| Error::Backend("panic inside the upstream crate"))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Zk>> {
    Ok(Box::new(Alg))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stream(u8);
    impl EntropySource for Stream {
        fn fill(&mut self, d: &mut [u8]) -> Result<()> {
            for b in d {
                self.0 = self.0.wrapping_mul(141).wrapping_add(17);
                *b = self.0;
            }
            Ok(())
        }
    }

    #[test]
    fn range() {
        for value in [0u64, 1, 0x1234_5678_9abc_def0, u64::MAX] {
            let g = generators().unwrap();
            let w = [&value.to_le_bytes()[..], &[7; 32]].concat();
            let v = g.commit_value(value, &scalar(&[7; 32]).unwrap()).to_bytes();
            let mut proof = Alg.prove(&[], &v, &w, &mut Stream(9)).unwrap();
            assert_eq!(proof.len(), PROOF);
            assert!(Alg.verify(&[], &v, &proof).unwrap());
            // the commitment to value - 1 or to a number of 65 bits with this proof
            for other in [
                v_plus(&g, value, -Scalar::ONE),
                v_plus(&g, value, Scalar::from(u64::MAX) + Scalar::ONE),
            ] {
                assert!(!Alg.verify(&[], &other, &proof).unwrap_or(false));
            }
            for i in (0..PROOF).step_by(29) {
                proof[i] ^= 1;
                assert!(!Alg.verify(&[], &v, &proof).unwrap_or(false), "byte {i}");
                proof[i] ^= 1;
            }
            let bad = [&(value ^ 1).to_le_bytes()[..], &[7; 32]].concat();
            assert!(Alg.prove(&[], &v, &bad, &mut Stream(9)).is_err());
        }
    }

    fn v_plus(g: &U64RangeProofProtocol, value: u64, d: Scalar) -> Vec<u8> {
        (g.commit_value(value, &scalar(&[7; 32]).unwrap()) + g.g * d)
            .to_bytes()
            .to_vec()
    }
}
