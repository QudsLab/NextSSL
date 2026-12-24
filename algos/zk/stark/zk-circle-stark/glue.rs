//! Circle STARK over Mersenne31 (Plonky3 crates p3-circle and p3-uni-stark 0.8.0, Poseidon2) for one computation:
//! n = 2^k - 1 steps of x -> x^3 + 42. Setup: the byte k (3..=16, default 10). Statement: the final value. Witness: the
//! start value. Both are 4 bytes little endian. The proof is not zero-knowledge.

use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::DuplexChallenger;
use p3_circle::CirclePcs;
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_fri::FriParameters;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_mersenne_31::{default_mersenne31_poseidon2_16, Mersenne31, Poseidon2Mersenne31};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{prove, verify, Proof, StarkConfig};

type Val = Mersenne31;
type Perm = Poseidon2Mersenne31<16>;
type Hash = PaddingFreeSponge<Perm, 16, 8, 8>;
type Compress = TruncatedPermutation<Perm, 2, 8, 16>;
type ValMmcs =
    MerkleTreeMmcs<<Val as Field>::Packing, <Val as Field>::Packing, Hash, Compress, 2, 8>;
type Challenge = BinomialExtensionField<Val, 3>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = DuplexChallenger<Val, Perm, 16, 8>;
type Pcs = CirclePcs<Val, ValMmcs, ChallengeMmcs>;
type Config = StarkConfig<Pcs, Challenge, Challenger>;

const DEFAULT_LOG: u8 = 10;
const MAX_PROOF: usize = 1 << 20;

fn config() -> Config {
    let perm = default_mersenne31_poseidon2_16();
    let mmcs = ValMmcs::new(Hash::new(perm.clone()), Compress::new(perm.clone()), 0);
    let fri = FriParameters {
        log_blowup: 1,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 100,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 16,
        mmcs: ChallengeMmcs::new(mmcs.clone()),
    };
    let pcs = Pcs {
        mmcs,
        fri_params: fri,
        _phantom: core::marker::PhantomData,
    };
    Config::new(pcs, Challenger::new(perm))
}

struct Work;

impl<F> BaseAir<F> for Work {
    fn width(&self) -> usize {
        1
    }

    fn num_public_values(&self) -> usize {
        1
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder> Air<AB> for Work {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let result = builder.public_values()[0];
        let x: AB::Expr = main.current_slice()[0].into();
        let next = main.next_slice()[0];
        let step = x.clone() * x.clone() * x.clone() + AB::Expr::from_u32(42);
        builder.when_transition().assert_eq(next, step);
        builder.when_last_row().assert_eq(x, result);
    }
}

fn log_of(setup: &[u8]) -> Result<u8> {
    match setup {
        [] => Ok(DEFAULT_LOG),
        [k] if (3..=16).contains(k) => Ok(*k),
        _ => Err(Error::InvalidInput("setup must be one byte k in 3..=16")),
    }
}

fn element(b: &[u8]) -> Result<Val> {
    let bytes: [u8; 4] = b
        .try_into()
        .map_err(|_| Error::InvalidInput("field elements are 4 bytes"))?;
    let v = u32::from_le_bytes(bytes);
    if v >= Val::ORDER_U32 {
        return Err(Error::InvalidInput("not a canonical field element"));
    }
    Ok(Val::from_u32(v))
}

fn guard<T>(f: impl FnOnce() -> T) -> Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .map_err(|_| Error::Backend("panic inside the upstream crate"))
}

struct S;

impl Zk for S {
    fn setup(&self, params: &[u8], _rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
        Ok(vec![log_of(params)?])
    }

    fn prove(
        &self,
        setup: &[u8],
        statement: &[u8],
        witness: &[u8],
        _rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        let log = log_of(setup)?;
        let result = element(statement)?;
        let witness = Zeroizing::new(witness.to_vec());
        let mut x = element(&witness)?;
        let mut column = Vec::with_capacity(1 << log);
        for _ in 0..1usize << log {
            column.push(x);
            x = x * x * x + Val::from_u32(42);
        }
        if column.last() != Some(&result) {
            return Err(Error::InvalidInput(
                "the witness does not lead to the statement",
            ));
        }
        let trace = RowMajorMatrix::new_col(column);
        let proof = guard(|| prove(&config(), &Work, trace, &[result]))?
            .map_err(|_| Error::Backend("circle stark prove failed"))?;
        postcard::to_allocvec(&proof).map_err(|_| Error::Backend("proof encoding"))
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        let log = log_of(setup)?;
        let result = element(statement)?;
        nextssl_core::check_len("proof", proof.len(), 1, MAX_PROOF)?;
        guard(|| {
            let bad = Error::InvalidInput("malformed STARK proof");
            let parsed: Proof<Config> = postcard::from_bytes(proof).map_err(|_| bad)?;
            // one encoding per proof: no trailing bytes, no long forms of integers
            if postcard::to_allocvec(&parsed).ok().as_deref() != Some(proof) {
                return Err(Error::InvalidInput("the proof encoding is not canonical"));
            }
            if parsed.degree_bits != usize::from(log) {
                return Ok(false);
            }
            Ok(verify(&config(), &Work, &parsed, &[result]).is_ok())
        })?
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

    struct Unused;
    impl EntropySource for Unused {
        fn fill(&mut self, _: &mut [u8]) -> Result<()> {
            Err(Error::EntropyFailure("not used"))
        }
    }

    fn pair(k: u8, x: u32) -> ([u8; 4], [u8; 4]) {
        let p = u64::from(Val::ORDER_U32);
        let mut y = u64::from(x);
        for _ in 0..(1u32 << k) - 1 {
            y = (y * y % p * y + 42) % p;
        }
        ((y as u32).to_le_bytes(), x.to_le_bytes())
    }

    #[test]
    fn prove_and_verify() {
        for k in [3u8, 7] {
            let (y, x) = pair(k, 3);
            let proof = S.prove(&[k], &y, &x, &mut Unused).unwrap();
            assert!(S.verify(&[k], &y, &proof).unwrap());
            for i in (0..proof.len()).step_by(proof.len() / 80) {
                let mut bad = proof.clone();
                bad[i] ^= 1;
                assert!(!S.verify(&[k], &y, &bad).unwrap_or(false), "byte {i}");
                bad[i] = 0xff;
                let _ = S.verify(&[k], &y, &bad);
            }
            let mut long = proof.clone();
            long.push(0);
            assert!(!S.verify(&[k], &y, &long).unwrap_or(false));
            assert!(!S.verify(&[k + 1], &y, &proof).unwrap_or(false));
            assert!(!S.verify(&[k], &pair(k, 4).0, &proof).unwrap_or(false));
            assert!(S.prove(&[k], &pair(k, 4).0, &x, &mut Unused).is_err());
        }
    }

    /// Own reference vectors: the proof of the deterministic prover.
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
        let (y, w) = pair(3, 3);
        let p = S.prove(&[3], &y, &w, &mut Unused).unwrap();
        println!("VEC 03 {} {} {}", hex(&y), hex(&w), hex(&p));
    }
}
