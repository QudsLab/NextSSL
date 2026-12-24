//! Halo2 (crate halo2_proofs 0.4.2, IPA commitment over Vesta, Blake2b transcript) for one circuit: x^3 + x + 5 = y.
//! Setup: the byte k in 4..=10, default 4. Statement: y. Witness: x. Both are 32 bytes little endian.

use core::convert::Infallible;
use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::pasta::group::ff::PrimeField;
use halo2_proofs::pasta::{EqAffine, Fp};
use halo2_proofs::plonk::{
    create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column, ConstraintSystem,
    Instance, Selector, SingleVerifier, VerifyingKey,
};
use halo2_proofs::poly::{commitment::Params as Ipa, Rotation};
use halo2_proofs::transcript::{Blake2bRead, Blake2bWrite, Challenge255};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use rand_core::{TryCryptoRng, TryRng};

const DEFAULT_K: u8 = 4;
const MAX_PROOF: usize = 1 << 16;

#[derive(Clone)]
struct Config {
    x: Column<Advice>,
    y: Column<Instance>,
    on: Selector,
}

struct Cubic(Value<Fp>);

impl Circuit<Fp> for Cubic {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self(Value::unknown())
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Config {
        let x = meta.advice_column();
        let y = meta.instance_column();
        let on = meta.selector();
        meta.create_gate("x^3 + x + 5 = y", |meta| {
            let on = meta.query_selector(on);
            let x = meta.query_advice(x, Rotation::cur());
            let y = meta.query_instance(y, Rotation::cur());
            let five = halo2_proofs::plonk::Expression::Constant(Fp::from(5));
            vec![on * (x.clone() * x.clone() * x.clone() + x + five - y)]
        });
        Config { x, y, on }
    }

    fn synthesize(
        &self,
        config: Config,
        mut layouter: impl Layouter<Fp>,
    ) -> core::result::Result<(), halo2_proofs::plonk::Error> {
        let _ = config.y;
        layouter.assign_region(
            || "cubic",
            |mut region| {
                config.on.enable(&mut region, 0)?;
                region.assign_advice(|| "x", config.x, 0, || self.0)?;
                Ok(())
            },
        )
    }
}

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

fn k_of(setup: &[u8]) -> Result<u8> {
    match setup {
        [] => Ok(DEFAULT_K),
        [k] if (4..=10).contains(k) => Ok(*k),
        _ => Err(Error::InvalidInput("setup must be one byte k in 4..=10")),
    }
}

fn element(b: &[u8]) -> Result<Fp> {
    let bytes: [u8; 32] = b
        .try_into()
        .map_err(|_| Error::InvalidInput("field elements are 32 bytes"))?;
    Option::from(Fp::from_repr(bytes)).ok_or(Error::InvalidInput("not a canonical field element"))
}

/// Parameters and verifying key: both follow from k alone.
fn keys(k: u8) -> Result<(Ipa<EqAffine>, VerifyingKey<EqAffine>)> {
    let params: Ipa<EqAffine> = Ipa::new(u32::from(k));
    let vk = keygen_vk(&params, &Cubic(Value::unknown()))
        .map_err(|_| Error::Backend("halo2 key generation failed"))?;
    Ok((params, vk))
}

struct S;

impl Zk for S {
    fn setup(&self, params: &[u8], _rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
        Ok(vec![k_of(params)?])
    }

    fn prove(
        &self,
        setup: &[u8],
        statement: &[u8],
        witness: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        let k = k_of(setup)?;
        let y = element(statement)?;
        let witness = Zeroizing::new(witness.to_vec());
        let x = element(&witness)?;
        if x.square() * x + x + Fp::from(5) != y {
            return Err(Error::InvalidInput(
                "the witness does not satisfy the statement",
            ));
        }
        let (params, vk) = keys(k)?;
        let pk = keygen_pk(&params, vk, &Cubic(Value::unknown()))
            .map_err(|_| Error::Backend("halo2 key generation failed"))?;
        let mut r = Rng {
            src: rng,
            failed: false,
        };
        let proof = guard(|| {
            let mut t = Blake2bWrite::<_, EqAffine, Challenge255<_>>::init(Vec::new());
            create_proof(
                &params,
                &pk,
                &[Cubic(Value::known(x))],
                &[&[&[y]]],
                &mut r,
                &mut t,
            )
            .map(|()| t.finalize())
        });
        if r.failed {
            return Err(Error::EntropyFailure("entropy source failed"));
        }
        proof?.map_err(|_| Error::Backend("halo2 prove failed"))
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        let k = k_of(setup)?;
        let y = element(statement)?;
        nextssl_core::check_len("proof", proof.len(), 32, MAX_PROOF)?;
        let (params, vk) = keys(k)?;
        guard(|| {
            let mut rest = proof;
            let mut t = Blake2bRead::<_, EqAffine, Challenge255<_>>::init(&mut rest);
            let strategy = SingleVerifier::new(&params);
            let ok = verify_proof(&params, &vk, strategy, &[&[&[y]]], &mut t).is_ok();
            ok && rest.is_empty()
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

    fn pair(x: u64) -> ([u8; 32], [u8; 32]) {
        let x = Fp::from(x);
        let y = x.square() * x + x + Fp::from(5);
        (y.to_repr(), x.to_repr())
    }

    #[test]
    fn prove_and_verify() {
        for k in [4u8, 6] {
            let (y, x) = pair(3);
            let proof = S.prove(&[k], &y, &x, &mut Stream(2)).unwrap();
            assert!(S.verify(&[k], &y, &proof).unwrap());
            for i in (0..proof.len()).step_by(proof.len() / 40) {
                let mut bad = proof.clone();
                bad[i] ^= 1;
                assert!(!S.verify(&[k], &y, &bad).unwrap_or(false), "byte {i}");
            }
            let mut long = proof.clone();
            long.push(0);
            assert!(!S.verify(&[k], &y, &long).unwrap_or(false));
            assert!(!S.verify(&[k], &pair(4).0, &proof).unwrap_or(false));
            assert!(S.prove(&[k], &pair(4).0, &x, &mut Stream(2)).is_err());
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
        for (k, x) in [(4u8, 3), (5, 11)] {
            let (y, w) = pair(x);
            let p = S.prove(&[k], &y, &w, &mut Stream(5)).unwrap();
            println!("VEC {k:02x} {} {} {}", hex(&y), hex(&w), hex(&p));
        }
    }
}
