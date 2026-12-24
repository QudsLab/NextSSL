//! RSA accumulator with membership proofs. The scheme steps follow the papers, as in johnoliverdriscoll/rsa-acc commit
//! a9d66ae5fdb0; the big-number or group arithmetic is the crate named in algo.toml. Setup: n and g of 256 bytes each;
//! the factors of n must be unknown. The proof starts with the value of the accumulator: the verifier must compare it
//! with the one it trusts. Elements become 256-bit primes by hashing. Lists: 2-byte length before each element, at most
//! 64 elements. Statement: the element. Witness: the other elements of the set. Not constant time.

use core::slice;
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use num_bigint_dig::{prime::probably_prime, BigUint};
use sha2::{Digest, Sha256};

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-commit-rsa-accumulator-v1";
/// Bytes of the modulus.
const W: usize = 256;
/// Most elements of one set.
const MAX: usize = 64;

/// The first prime among SHA-256(LABEL || data || counter) with the top and the low bit set.
fn hash_to_prime(data: &[&[u8]]) -> BigUint {
    let mut h = Sha256::new_with_prefix(LABEL);
    data.iter().for_each(|d| h.update(d));
    let mut i = 0u32;
    loop {
        let mut d = h.clone().chain_update(i.to_be_bytes()).finalize();
        d[0] |= 0x80;
        d[31] |= 1;
        let p = BigUint::from_bytes_be(&d);
        if probably_prime(&p, 24) {
            return p;
        }
        i += 1;
    }
}

/// n and g of the setup.
fn group(setup: &[u8]) -> Result<(BigUint, BigUint)> {
    let v = nums("setup", setup, W, 2)?;
    if v[0].bits() != 8 * W || &v[0] % 2u8 == BigUint::default() || v[1] >= v[0] || v[1].bits() < 2
    {
        return Err(Error::InvalidInput("bad setup"));
    }
    Ok((v[0].clone(), v[1].clone()))
}

/// Decodes a list of elements, each with its length as two bytes in front.
fn list(mut b: &[u8]) -> Result<Vec<&[u8]>> {
    let mut out: Vec<&[u8]> = Vec::new();
    while !b.is_empty() {
        let (e, rest) = b
            .split_first_chunk::<2>()
            .and_then(|(n, r)| r.split_at_checked(usize::from(u16::from_be_bytes(*n))))
            .ok_or(Error::InvalidInput("a list of elements ends too early"))?;
        if out.len() == MAX || out.contains(&e) {
            return Err(Error::InvalidInput(
                "a set has at most 64 different elements",
            ));
        }
        out.push(e);
        b = rest;
    }
    Ok(out)
}

/// The product of the primes of a set.
fn product(set: &[&[u8]]) -> BigUint {
    set.iter().fold(BigUint::from(1u8), |t, e| {
        t * hash_to_prime(&[b"element", e])
    })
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
/// Inverse of `join`: exactly `n` numbers of `w` bytes.
fn nums(what: &'static str, b: &[u8], w: usize, n: usize) -> Result<Vec<BigUint>> {
    Len::fixed(n * w).check(what, b.len())?;
    Ok(b.chunks(w).map(BigUint::from_bytes_be).collect())
}

fn setup(rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let zero = BigUint::default();
    // the factors are dropped
    let n = prime(rng, 1024, &zero)? * prime(rng, 1024, &zero)?;
    let u = below(rng, &n)?;
    Ok(join(&[&n, &(&u * &u % &n)], W).to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    _rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let (n, g) = group(setup)?;
    let others = list(witness)?;
    if others.contains(&statement) {
        return Err(Error::InvalidInput("the element is twice in the set"));
    }
    let w = g.modpow(&product(&others), &n);
    let a = w.modpow(&product(slice::from_ref(&statement)), &n);
    Ok(join(&[&a, &w], W).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let (n, _) = group(setup)?;
    let v = nums("proof", proof, W, 2)?;
    Ok(v[0] < n
        && v[1] < n
        && v[1].bits() > 1
        && v[1].modpow(&product(slice::from_ref(&statement)), &n) == v[0])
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
