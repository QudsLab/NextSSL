//! Guillou-Quisquater proof of knowledge of an e-th root modulo n, non-interactive. The scheme steps follow
//! ab300819/applied-cryptography commit 3fddc4cda2e1, PATE; the big-number or group arithmetic is the crate named in
//! algo.toml. Setup: a 2048-bit modulus whose factors nobody keeps. Statement X = s^e mod n, witness s, proof challenge
//! || answer. Not constant time.

use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};
use sha2::{Digest, Sha256};

const W: usize = 256;
const LABEL: &[u8] = b"nextssl-zk-sigma-guillou-quisquater-v1";
/// The exponent is the prime 2^256 + 297: longer than the challenge.
const E_LOW: u16 = 297;

fn exponent() -> BigUint {
    (BigUint::from(1u8) << 256) + E_LOW
}

fn modulus(setup: &[u8]) -> Result<BigUint> {
    let n = BigUint::from_bytes_be(setup);
    if setup.len() != W || n.bits() != 8 * W || &n % 2u8 == BigUint::default() {
        return Err(Error::InvalidInput("the setup is not a 2048-bit modulus"));
    }
    Ok(n)
}

fn challenge(setup: &[u8], statement: &[u8], r: &BigUint) -> Vec<u8> {
    let h = Sha256::new_with_prefix(LABEL).chain_update(setup);
    let h = h.chain_update(statement).chain_update(&join(&[r], W)[..]);
    h.finalize().to_vec()
}

/// A uniform number in `1..m`, by rejection.
fn below(rng: &mut dyn EntropySource, m: &BigUint) -> Result<BigUint> {
    let bits = m.bits();
    let mut b = Zeroizing::new(vec![0u8; bits.div_ceil(8)]);
    for _ in 0..1000 {
        rng.fill(&mut b)?;
        if bits % 8 != 0 {
            b[0] &= (1 << (bits % 8)) - 1;
        }
        let v = BigUint::from_bytes_be(&b);
        if v.bits() != 0 && &v < m {
            return Ok(v);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable number",
    ))
}
/// A random prime `f(v) = v * step + 1` (or `v` itself for step 0) of exactly `bits` bits whose top two bits are set.
fn prime(rng: &mut dyn EntropySource, bits: usize, step: &BigUint) -> Result<BigUint> {
    let mut b = Zeroizing::new(vec![0u8; bits.div_ceil(8)]);
    for _ in 0..200_000 {
        rng.fill(&mut b)?;
        let mut v = BigUint::from_bytes_be(&b) >> (8 * b.len() - bits);
        v |= BigUint::from(3u8) << (bits - 2);
        if step.bits() == 0 {
            v |= BigUint::from(1u8);
        } else {
            v = &v / step * step + 1u8;
        }
        if v.bits() == bits && probably_prime(&v, 24) {
            return Ok(v);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable prime",
    ))
}
/// `a^-1 mod m`.
fn inv(a: &BigUint, m: &BigUint) -> Result<BigUint> {
    a.clone()
        .mod_inverse(m)
        .and_then(|v| v.to_biguint())
        .ok_or(Error::InvalidInput("a value has no inverse"))
}
/// Big-endian numbers of `w` bytes each, concatenated.
fn join(v: &[&BigUint], w: usize) -> Zeroizing<Vec<u8>> {
    let mut o = Zeroizing::new(Vec::with_capacity(v.len() * w));
    for x in v {
        let b = Zeroizing::new(x.to_bytes_be());
        let end = o.len() + w - b.len();
        o.resize(end, 0);
        o.extend_from_slice(&b);
    }
    o
}

fn setup(rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let zero = BigUint::default();
    // the factors are dropped: whoever knows them can prove everything
    Ok(join(&[&(prime(rng, 1024, &zero)? * prime(rng, 1024, &zero)?)], W).to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let n = modulus(setup)?;
    let s = BigUint::from_bytes_be(witness);
    if statement.len() != W
        || witness.len() != W
        || s.modpow(&exponent(), &n) != BigUint::from_bytes_be(statement)
    {
        return Err(Error::InvalidInput(
            "the witness does not match the statement",
        ));
    }
    let k = below(rng, &n)?;
    let c = challenge(setup, statement, &k.modpow(&exponent(), &n));
    let z = k * s.modpow(&BigUint::from_bytes_be(&c), &n) % &n;
    Ok([&c[..], &join(&[&z], W)].concat())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let n = modulus(setup)?;
    let x = BigUint::from_bytes_be(statement);
    Len::fixed(32 + W).check("proof", proof.len())?;
    if statement.len() != W || x >= n {
        return Err(Error::InvalidInput("bad statement"));
    }
    let (c, z) = proof.split_at(32);
    let z = BigUint::from_bytes_be(z);
    if z >= n || z.bits() == 0 {
        return Ok(false);
    }
    let xi = inv(&x, &n)?;
    let r = z.modpow(&exponent(), &n) * xi.modpow(&BigUint::from_bytes_be(c), &n) % &n;
    Ok(challenge(setup, statement, &r) == c)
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
