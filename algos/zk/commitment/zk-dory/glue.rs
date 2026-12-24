//! Dory polynomial commitment (crate dory-pcs 0.6.0, BN254), transparent and not hiding. Setup: n (1 byte) and the
//! generators, sampled from the caller's entropy source. Statement: commitment, point, value of a multilinear
//! polynomial in n variables. Witness: its 2^n coefficients.

use ark_bn254::{Fr, G1Projective, G2Projective};
use ark_ff::UniformRand;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use dory_pcs::backends::arkworks::{
    ArkDoryProof, ArkFr, ArkG1, ArkG2, ArkGT, ArkworksPolynomial, Blake2bTranscript, G1Routines,
    G2Routines, BN254,
};
use dory_pcs::primitives::arithmetic::PairingCurve;
use dory_pcs::primitives::poly::Polynomial;
use dory_pcs::primitives::transcript::Transcript;
use dory_pcs::setup::ProverSetup;
use dory_pcs::{prove, verify, Transparent};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use rand_core::{CryptoRng, RngCore};

const LABEL: &[u8] = b"nextssl-zk-dory-v1";
const DEFAULT_VARS: u8 = 4;
const MAX_PROOF: usize = 1 << 16;
const GT: usize = 384;

/// The upstream RNG trait cannot fail: a failing source aborts with a panic that `guard` turns into an error.
struct Rng<'a> {
    src: &'a mut dyn EntropySource,
    failed: bool,
}

impl RngCore for Rng<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        if self.src.fill(out).is_err() {
            self.failed = true;
            panic!("entropy source failed");
        }
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> core::result::Result<(), rand_core::Error> {
        self.fill_bytes(out);
        Ok(())
    }
}

impl CryptoRng for Rng<'_> {}

fn guard<T>(f: impl FnOnce() -> T) -> Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .map_err(|_| Error::Backend("panic inside the upstream crate"))
}

fn vars_of(params: &[u8]) -> Result<u8> {
    match params {
        [] => Ok(DEFAULT_VARS),
        [n] if (2..=10).contains(n) => Ok(*n),
        _ => Err(Error::InvalidInput(
            "parameters must be one byte n in 2..=10",
        )),
    }
}

/// Rows and columns of the coefficient matrix, in bits.
fn shape(n: u8) -> (usize, usize) {
    let nu = usize::from(n) / 2;
    (nu, usize::from(n) - nu)
}

fn put<T: CanonicalSerialize>(out: &mut Vec<u8>, x: &T) -> Result<()> {
    x.serialize_compressed(out)
        .map_err(|_| Error::Backend("encoding"))
}

fn take<T: CanonicalDeserialize>(b: &mut &[u8]) -> Result<T> {
    T::deserialize_compressed(b)
        .map_err(|_| Error::InvalidInput("malformed group element or number"))
}

fn load(setup: &[u8]) -> Result<(u8, ProverSetup<BN254>)> {
    let bad = Error::InvalidInput("malformed setup");
    let (n, mut b) = setup.split_first().ok_or(bad)?;
    let n = vars_of(&[*n])?;
    let size = 1usize << shape(n).1;
    let g1_vec = (0..size)
        .map(|_| take::<G1Projective>(&mut b).map(ArkG1))
        .collect::<Result<Vec<_>>>()?;
    let g2_vec = (0..size)
        .map(|_| take::<G2Projective>(&mut b).map(ArkG2))
        .collect::<Result<Vec<_>>>()?;
    let h1 = ArkG1(take(&mut b)?);
    let h2 = ArkG2(take(&mut b)?);
    if !b.is_empty() {
        return Err(Error::InvalidInput("malformed setup"));
    }
    let ht = BN254::pair(&h1, &h2);
    Ok((
        n,
        ProverSetup {
            g1_vec,
            g2_vec,
            h1,
            h2,
            ht,
        },
    ))
}

fn scalars(b: &mut &[u8], count: usize) -> Result<Vec<ArkFr>> {
    (0..count).map(|_| take::<Fr>(b).map(ArkFr)).collect()
}

/// Commitment, point and value.
fn claim(n: u8, statement: &[u8]) -> Result<(ArkGT, Vec<ArkFr>, ArkFr)> {
    let len = GT + 32 * (usize::from(n) + 1);
    nextssl_core::check_len("statement", statement.len(), len, len)?;
    let mut b = statement;
    let commitment = ArkGT(take(&mut b)?);
    let point = scalars(&mut b, usize::from(n))?;
    let value = ArkFr(take(&mut b)?);
    Ok((commitment, point, value))
}

fn transcript(statement: &[u8]) -> Blake2bTranscript<BN254> {
    let mut t = Blake2bTranscript::<BN254>::new(LABEL);
    t.append_bytes(b"statement", statement);
    t
}

struct S;

impl Zk for S {
    fn setup(&self, params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
        let n = vars_of(params)?;
        let size = 1usize << shape(n).1;
        let mut r = Rng {
            src: rng,
            failed: false,
        };
        // random points: nobody knows relations between them
        let points = guard(|| {
            let g1: Vec<G1Projective> = (0..=size).map(|_| G1Projective::rand(&mut r)).collect();
            let g2: Vec<G2Projective> = (0..=size).map(|_| G2Projective::rand(&mut r)).collect();
            (g1, g2)
        });
        if r.failed {
            return Err(Error::EntropyFailure("entropy source failed"));
        }
        let (g1, g2) = points?;
        let mut out = vec![n];
        g1[..size].iter().try_for_each(|p| put(&mut out, p))?;
        g2[..size].iter().try_for_each(|p| put(&mut out, p))?;
        put(&mut out, &g1[size])?;
        put(&mut out, &g2[size])?;
        Ok(out)
    }

    fn prove(
        &self,
        setup: &[u8],
        statement: &[u8],
        witness: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        let (n, s) = load(setup)?;
        let (commitment, point, value) = claim(n, statement)?;
        let len = 32usize << n;
        nextssl_core::check_len("witness", witness.len(), len, len)?;
        let witness = Zeroizing::new(witness.to_vec());
        let mut w: &[u8] = &witness;
        let poly = ArkworksPolynomial::new(scalars(&mut w, 1 << n)?);
        let (nu, sigma) = shape(n);
        let mut r = Rng {
            src: rng,
            failed: false,
        };
        let out = guard(|| {
            let (tier_2, rows, blind) = poly
                .commit::<BN254, Transparent, G1Routines>(nu, sigma, &s, &mut r)
                .map_err(|_| Error::Backend("dory commit failed"))?;
            if tier_2 != commitment || poly.evaluate(&point) != value {
                return Err(Error::InvalidInput(
                    "the witness does not open the commitment",
                ));
            }
            let (proof, _) = prove::<_, BN254, G1Routines, G2Routines, _, _, Transparent>(
                &poly,
                &point,
                rows,
                blind,
                nu,
                sigma,
                &s,
                &mut transcript(statement),
                &mut r,
            )
            .map_err(|_| Error::Backend("dory prove failed"))?;
            let mut out = Vec::new();
            put(&mut out, &proof)?;
            Ok(out)
        });
        if r.failed {
            return Err(Error::EntropyFailure("entropy source failed"));
        }
        out?
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        let (n, s) = load(setup)?;
        let (commitment, point, value) = claim(n, statement)?;
        nextssl_core::check_len("proof", proof.len(), 1, MAX_PROOF)?;
        let mut b = proof;
        let parsed: ArkDoryProof = guard(|| take(&mut b))??;
        if !b.is_empty() {
            return Err(Error::InvalidInput("trailing bytes"));
        }
        if (parsed.nu, parsed.sigma) != shape(n) {
            return Ok(false);
        }
        guard(|| {
            verify::<_, BN254, G1Routines, G2Routines, _>(
                commitment,
                value,
                &point,
                &parsed,
                s.to_verifier_setup(),
                &mut transcript(statement),
            )
            .is_ok()
        })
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

    /// Setup, statement and witness for the polynomial with coefficients 1, 2, 3, ...
    fn instance(n: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let setup = S.setup(&[n], &mut Stream(7)).unwrap();
        let (_, s) = load(&setup).unwrap();
        let coefficients: Vec<ArkFr> = (1..=1u64 << n).map(|i| ArkFr(Fr::from(i))).collect();
        let point: Vec<ArkFr> = (0..n).map(|i| ArkFr(Fr::from(u64::from(i) + 11))).collect();
        let mut witness = Vec::new();
        coefficients
            .iter()
            .for_each(|c| put(&mut witness, &c.0).unwrap());
        let poly = ArkworksPolynomial::new(coefficients);
        let (nu, sigma) = shape(n);
        let (c, _, _) = poly
            .commit::<BN254, Transparent, G1Routines>(
                nu,
                sigma,
                &s,
                &mut Rng {
                    src: &mut Stream(1),
                    failed: false,
                },
            )
            .unwrap();
        let mut statement = Vec::new();
        put(&mut statement, &c.0).unwrap();
        point
            .iter()
            .for_each(|x| put(&mut statement, &x.0).unwrap());
        put(&mut statement, &poly.evaluate(&point).0).unwrap();
        (setup, statement, witness)
    }

    #[test]
    fn prove_and_verify() {
        for n in [2u8, 5] {
            let (setup, st, w) = instance(n);
            let proof = S.prove(&setup, &st, &w, &mut Stream(2)).unwrap();
            assert!(S.verify(&setup, &st, &proof).unwrap());
            for i in (0..proof.len()).step_by(proof.len() / 40) {
                let mut bad = proof.clone();
                bad[i] ^= 1;
                assert!(!S.verify(&setup, &st, &bad).unwrap_or(false), "byte {i}");
            }
            let mut long = proof.clone();
            long.push(0);
            assert!(!S.verify(&setup, &st, &long).unwrap_or(false));
            let mut other = st.clone();
            let last = other.len() - 32;
            other[last] ^= 1;
            assert!(!S.verify(&setup, &other, &proof).unwrap_or(false));
            assert!(S.prove(&setup, &other, &w, &mut Stream(2)).is_err());
        }
    }

    /// Own reference vectors: the proof for a fixed entropy stream, checked to stay verifiable.
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let [p, st, proof] = ["setup_hex", "statement_hex", "proof_hex"].map(|k| unhex(&v[k]));
            assert!(S.verify(&p, &st, &proof).unwrap(), "{}", v["id"]);
        }
    }

    #[test]
    #[ignore = "prints the vectors of kat/kat.json"]
    fn print_vectors() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let (setup, st, w) = instance(2);
        let p = S.prove(&setup, &st, &w, &mut Stream(5)).unwrap();
        println!("VEC {} {} {} {}", hex(&setup), hex(&st), hex(&w), hex(&p));
    }
}
