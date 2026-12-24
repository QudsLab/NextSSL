//! STARK with the Winterfell crate (0.13.1) for one computation: n = 2^k - 1 steps of x -> x^3 + 42 over its 128-bit
//! field. Setup: the byte k (3..=16, default 10). Statement: the final value. Witness: the start value. Both are 16
//! bytes little endian. The proof is not zero-knowledge.

use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use winter_air::proof::Context;
use winterfell::crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree};
use winterfell::math::{fields::f128::BaseElement, FieldElement, StarkField, ToElements};
use winterfell::matrix::ColMatrix;
use winterfell::{
    AcceptableOptions, Air, AirContext, Assertion, AuxRandElements, BatchingMethod,
    CompositionPoly, CompositionPolyTrace, ConstraintCompositionCoefficients,
    DefaultConstraintCommitment, DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame,
    FieldExtension, PartitionOptions, Proof, ProofOptions, Prover, StarkDomain, Trace, TraceInfo,
    TracePolyTable, TraceTable, TransitionConstraintDegree,
};

type Hasher = Blake3_256<BaseElement>;
type Coin = DefaultRandomCoin<Hasher>;
type Tree = MerkleTree<Hasher>;

const DEFAULT_LOG: u8 = 10;
const MAX_PROOF: usize = 1 << 20;

fn step(x: BaseElement) -> BaseElement {
    x * x * x + BaseElement::new(42)
}

/// The public input: the end of the computation.
#[derive(Clone)]
struct Public {
    result: BaseElement,
}

impl ToElements<BaseElement> for Public {
    fn to_elements(&self) -> Vec<BaseElement> {
        vec![self.result]
    }
}

struct Work {
    context: AirContext<BaseElement>,
    public: Public,
}

impl Air for Work {
    type BaseField = BaseElement;
    type PublicInputs = Public;

    fn new(info: TraceInfo, public: Public, options: ProofOptions) -> Self {
        let degrees = vec![TransitionConstraintDegree::new(3)];
        Self {
            context: AirContext::new(info, degrees, 1, options),
            public,
        }
    }

    fn context(&self) -> &AirContext<BaseElement> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement<BaseField = BaseElement>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic: &[E],
        out: &mut [E],
    ) {
        let x = frame.current()[0];
        out[0] = frame.next()[0] - (x * x * x + E::from(BaseElement::new(42)));
    }

    fn get_assertions(&self) -> Vec<Assertion<BaseElement>> {
        vec![Assertion::single(
            0,
            self.trace_length() - 1,
            self.public.result,
        )]
    }
}

struct WorkProver(ProofOptions);

impl Prover for WorkProver {
    type BaseField = BaseElement;
    type Air = Work;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Hasher;
    type VC = Tree;
    type RandomCoin = Coin;
    type TraceLde<E: FieldElement<BaseField = BaseElement>> = DefaultTraceLde<E, Hasher, Tree>;
    type ConstraintCommitment<E: FieldElement<BaseField = BaseElement>> =
        DefaultConstraintCommitment<E, Hasher, Tree>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = BaseElement>> =
        DefaultConstraintEvaluator<'a, Work, E>;

    fn get_pub_inputs(&self, trace: &Self::Trace) -> Public {
        Public {
            result: trace.get(0, trace.length() - 1),
        }
    }

    fn options(&self) -> &ProofOptions {
        &self.0
    }

    fn new_trace_lde<E: FieldElement<BaseField = BaseElement>>(
        &self,
        info: &TraceInfo,
        main: &ColMatrix<BaseElement>,
        domain: &StarkDomain<BaseElement>,
        partitions: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(info, main, domain, partitions)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = BaseElement>>(
        &self,
        composition: CompositionPolyTrace<E>,
        columns: usize,
        domain: &StarkDomain<BaseElement>,
        partitions: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(composition, columns, domain, partitions)
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = BaseElement>>(
        &self,
        air: &'a Work,
        aux: Option<AuxRandElements<E>>,
        coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux, coefficients)
    }
}

fn options() -> ProofOptions {
    ProofOptions::new(
        32,
        8,
        16,
        FieldExtension::None,
        8,
        127,
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

fn log_of(setup: &[u8]) -> Result<u8> {
    match setup {
        [] => Ok(DEFAULT_LOG),
        [k] if (3..=16).contains(k) => Ok(*k),
        _ => Err(Error::InvalidInput("setup must be one byte k in 3..=16")),
    }
}

fn element(name: &'static str, b: &[u8]) -> Result<BaseElement> {
    let bytes: [u8; 16] = b
        .try_into()
        .map_err(|_| Error::InvalidInput("field elements are 16 bytes"))?;
    let v = u128::from_le_bytes(bytes);
    if v >= BaseElement::MODULUS {
        return Err(Error::InvalidInput(name));
    }
    Ok(BaseElement::new(v))
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(head)
}

/// The upstream variable-length integer: the trailing zeros of the first byte give the size.
fn varint(b: &mut &[u8]) -> Option<usize> {
    let size = b.first()?.trailing_zeros() as usize + 1;
    let mut v = [0u8; 8];
    let n = if size == 9 {
        take(b, 1)?;
        v.copy_from_slice(take(b, 8)?);
        u64::from_le_bytes(v)
    } else {
        v[..size].copy_from_slice(take(b, size)?);
        u64::from_le_bytes(v) >> size
    };
    usize::try_from(n).ok()
}

/// A little endian length of `size` bytes and that many bytes.
fn prefixed<'a>(b: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let mut n = [0u8; 8];
    n[..size].copy_from_slice(take(b, size)?);
    take(b, usize::try_from(u64::from_le_bytes(n)).ok()?)
}

/// A batch Merkle proof: depth, then lists of 32-byte digests.
fn paths(mut b: &[u8]) -> Option<()> {
    take(&mut b, 1)?;
    let lists = varint(&mut b)?;
    if lists > b.len() {
        return None;
    }
    for _ in 0..lists {
        let n = varint(&mut b)?;
        take(&mut b, n.checked_mul(32)?)?;
    }
    Some(())
}

/// The upstream parser reserves memory for the lengths it reads, so every such length is compared with the input first.
fn bounded(proof: &[u8], header: &[u8]) -> Option<()> {
    let mut b = proof.strip_prefix(header)?;
    take(&mut b, 1)?; // number of unique queries
    prefixed(&mut b, 2)?; // commitments
    for _ in 0..2 {
        // values and paths of the trace queries, then of the constraint queries
        let n = varint(&mut b)?;
        take(&mut b, n)?;
        let n = varint(&mut b)?;
        paths(take(&mut b, n)?)?;
    }
    prefixed(&mut b, 2)?; // out-of-domain trace values
    prefixed(&mut b, 2)?; // out-of-domain constraint values
    for _ in 0..take(&mut b, 1)?[0] {
        prefixed(&mut b, 4)?; // values of a FRI layer
        paths(prefixed(&mut b, 4)?)?;
    }
    prefixed(&mut b, 2)?; // FRI remainder
                          // the verifier ignores the number of FRI partitions; the prover writes 0, then the 8-byte nonce follows
    (take(&mut b, 1)?[0] == 0 && b.len() == 8).then_some(())
}

/// The bytes every proof of this setup starts with.
fn header(log: u8) -> Vec<u8> {
    use winter_utils::Serializable;
    Context::new::<BaseElement>(TraceInfo::new(1, 1 << log), options(), 2).to_bytes()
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
        let result = element("the statement is not a field element", statement)?;
        let witness = Zeroizing::new(witness.to_vec());
        let mut x = element("the witness is not a field element", &witness)?;
        let mut column = Vec::with_capacity(1 << log);
        for _ in 0..1usize << log {
            column.push(x);
            x = step(x);
        }
        if column.last() != Some(&result) {
            return Err(Error::InvalidInput(
                "the witness does not lead to the statement",
            ));
        }
        let proof = guard(|| WorkProver(options()).prove(TraceTable::init(vec![column])))?
            .map_err(|_| Error::Backend("winterfell prove failed"))?;
        Ok(proof.to_bytes())
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        let log = log_of(setup)?;
        let result = element("the statement is not a field element", statement)?;
        nextssl_core::check_len("proof", proof.len(), 1, MAX_PROOF)?;
        if bounded(proof, &header(log)).is_none() {
            return Err(Error::InvalidInput("malformed proof for this setup"));
        }
        guard(|| {
            let proof = Proof::from_bytes(proof)
                .map_err(|_| Error::InvalidInput("malformed STARK proof"))?;
            let accept = AcceptableOptions::OptionSet(vec![options()]);
            let public = Public { result };
            Ok(winterfell::verify::<Work, Hasher, Coin, Tree>(proof, public, &accept).is_ok())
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

    struct None_;
    impl EntropySource for None_ {
        fn fill(&mut self, _: &mut [u8]) -> Result<()> {
            Err(Error::EntropyFailure("not used"))
        }
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let [p, st, w] = ["setup_hex", "statement_hex", "witness_hex"].map(|k| unhex(&v[k]));
            let proof = S.prove(&p, &st, &w, &mut None_).unwrap();
            assert!(S.verify(&p, &st, &proof).unwrap(), "{}", v["id"]);
            // The upstream panics on some malformed proofs. guard() turns that into an error where panics unwind; a
            // target that aborts on panic (wasm32) stops instead, so it only replays the vectors.
            if cfg!(panic = "abort") {
                continue;
            }
            for i in (0..proof.len()).step_by(7) {
                let mut bad = proof.clone();
                bad[i] ^= 1;
                assert!(
                    !S.verify(&p, &st, &bad).unwrap_or(false),
                    "byte {i} of {}",
                    proof.len()
                );
                bad[i] = 0;
                let _ = S.verify(&p, &st, &bad);
                bad[i] = 0xff;
                let _ = S.verify(&p, &st, &bad);
            }
            for n in (0..proof.len()).step_by(101) {
                assert!(!S.verify(&p, &st, &proof[..n]).unwrap_or(false));
            }
            let mut other = st.clone();
            other[0] ^= 1;
            assert!(!S.verify(&p, &other, &proof).unwrap_or(false));
            assert!(S.prove(&p, &other, &w, &mut None_).is_err());
        }
    }
}
