//! Bulletproofs+ range proof (crate tari_bulletproofs_plus 0.5.4) for one value in [0, 2^n) over Ristretto255.
//! Setup: the byte n in {8, 16, 32, 64}, default 64. Statement: the 32-byte commitment. Witness: the value (8 bytes
//! little endian) and the blinding scalar (32 bytes).

use core::convert::Infallible;
// links the critical-section implementation of the `std` feature
use critical_section as _;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::{RistrettoPoint, Scalar};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use rand_core::{TryCryptoRng, TryRng};
use tari_bulletproofs_plus::commitment_opening::CommitmentOpening;
use tari_bulletproofs_plus::generators::pedersen_gens::ExtensionDegree;
use tari_bulletproofs_plus::range_parameters::RangeParameters;
use tari_bulletproofs_plus::range_proof::{RangeProof, VerifyAction};
use tari_bulletproofs_plus::range_statement::RangeStatement;
use tari_bulletproofs_plus::range_witness::RangeWitness;
use tari_bulletproofs_plus::{ristretto, Transcript};

const LABEL: &[u8] = b"nextssl-bulletproofs-plus-v1";
const MAX_PROOF: usize = 4096;

/// The upstream RNG trait cannot fail: a failing source aborts with a panic that `prove` turns into an error.
struct Rng<'a> {
    src: &'a mut dyn EntropySource,
    failed: bool,
}

impl TryRng for Rng<'_> {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> core::result::Result<(), Infallible> {
        if self.src.fill(out).is_err() {
            self.failed = true;
            panic!("entropy source failed");
        }
        Ok(())
    }
}

impl TryCryptoRng for Rng<'_> {}

fn guard<T>(f: impl FnOnce() -> T) -> Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .map_err(|_| Error::Backend("panic inside the upstream crate"))
}

fn bits_of(setup: &[u8]) -> Result<usize> {
    match setup {
        [] => Ok(64),
        [n] if matches!(*n, 8 | 16 | 32 | 64) => Ok(usize::from(*n)),
        _ => Err(Error::InvalidInput(
            "setup must be one byte in {8, 16, 32, 64}",
        )),
    }
}

fn statement_of(n: usize, commitment: &[u8]) -> Result<RangeStatement<RistrettoPoint>> {
    let point = CompressedRistretto::from_slice(commitment)
        .ok()
        .and_then(|c| c.decompress())
        .ok_or(Error::InvalidInput("the statement is not a commitment"))?;
    let gens =
        ristretto::create_pedersen_gens_with_extension_degree(ExtensionDegree::DefaultPedersen);
    let params = RangeParameters::init(n, 1, gens).map_err(|_| Error::Backend("parameters"))?;
    RangeStatement::init(params, vec![point], vec![None], None)
        .map_err(|_| Error::Backend("statement"))
}

struct S;

impl Zk for S {
    fn setup(&self, params: &[u8], _rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
        Ok(vec![bits_of(params)? as u8])
    }

    fn prove(
        &self,
        setup: &[u8],
        statement: &[u8],
        witness: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        let n = bits_of(setup)?;
        nextssl_core::check_len("statement", statement.len(), 32, 32)?;
        nextssl_core::check_len("witness", witness.len(), 40, 40)?;
        let w = Zeroizing::new(witness.to_vec());
        let mut value = Zeroizing::new([0u8; 8]);
        value.copy_from_slice(&w[..8]);
        let value = u64::from_le_bytes(*value);
        if n < 64 && value >> n != 0 {
            return Err(Error::InvalidInput("value does not fit the range"));
        }
        let mut blinding = Zeroizing::new([0u8; 32]);
        blinding.copy_from_slice(&w[8..]);
        let blinding = Zeroizing::new(
            Option::<Scalar>::from(Scalar::from_canonical_bytes(*blinding))
                .ok_or(Error::InvalidInput("blinding is not a canonical scalar"))?,
        );
        let statement = statement_of(n, statement)?;
        let committed = statement
            .generators
            .pc_gens()
            .commit(&Scalar::from(value), &[*blinding])
            .map_err(|_| Error::Backend("commit"))?;
        if statement.commitments.first() != Some(&committed) {
            return Err(Error::InvalidInput(
                "statement is not the commitment of the witness",
            ));
        }
        let opening = RangeWitness::init(vec![CommitmentOpening::new(value, vec![*blinding])])
            .map_err(|_| Error::Backend("witness"))?;
        let mut r = Rng {
            src: rng,
            failed: false,
        };
        let proof = guard(|| {
            RangeProof::prove_with_rng(&mut Transcript::new(LABEL), &statement, &opening, &mut r)
        });
        if r.failed {
            return Err(Error::EntropyFailure("entropy source failed"));
        }
        Ok(proof?
            .map_err(|_| Error::Backend("bulletproofs+ prove failed"))?
            .to_bytes())
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        let n = bits_of(setup)?;
        nextssl_core::check_len("statement", statement.len(), 32, 32)?;
        nextssl_core::check_len("proof", proof.len(), 1, MAX_PROOF)?;
        let statement = statement_of(n, statement)?;
        let proof = RangeProof::<RistrettoPoint>::from_bytes(proof)
            .map_err(|_| Error::InvalidInput("malformed range proof"))?;
        guard(|| {
            RangeProof::verify_batch(
                &mut [Transcript::new(LABEL)],
                &[statement],
                &[proof],
                VerifyAction::VerifyOnly,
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

    #[test]
    fn prove_and_verify() {
        for n in [8u8, 16, 32, 64] {
            let value = 200u64;
            let blinding = Scalar::from(12345u64);
            let gens = ristretto::create_pedersen_gens_with_extension_degree(
                ExtensionDegree::DefaultPedersen,
            );
            let c = gens.commit(&Scalar::from(value), &[blinding]).unwrap();
            let st = c.compress().to_bytes();
            let mut w = value.to_le_bytes().to_vec();
            w.extend_from_slice(blinding.as_bytes());
            let setup = S.setup(&[n], &mut Stream(1)).unwrap();
            let proof = S.prove(&setup, &st, &w, &mut Stream(2)).unwrap();
            assert!(S.verify(&setup, &st, &proof).unwrap());
            for i in (0..proof.len()).step_by(13) {
                let mut bad = proof.clone();
                bad[i] ^= 1;
                assert!(!S.verify(&setup, &st, &bad).unwrap_or(false), "byte {i}");
            }
            assert!(!S.verify(&setup, &st, &proof[1..]).unwrap_or(false));
            w[0] ^= 1;
            assert!(S.prove(&setup, &st, &w, &mut Stream(2)).is_err());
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
        let gens =
            ristretto::create_pedersen_gens_with_extension_degree(ExtensionDegree::DefaultPedersen);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        for n in [8u8, 64] {
            let c = gens
                .commit(&Scalar::from(77u64), &[Scalar::from(9u64)])
                .unwrap()
                .compress()
                .to_bytes();
            let mut w = 77u64.to_le_bytes().to_vec();
            w.extend_from_slice(Scalar::from(9u64).as_bytes());
            let p = S.prove(&[n], &c, &w, &mut Stream(5)).unwrap();
            println!("VEC {n:02x} {} {} {}", hex(&c), hex(&w), hex(&p));
        }
    }
}
