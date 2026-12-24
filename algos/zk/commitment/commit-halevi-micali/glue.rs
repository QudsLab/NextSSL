//! Halevi-Micali commitment from a collision-free hash (SHA-256) and a Toeplitz universal hash. The scheme steps follow
//! the paper, section 4; the big-number or group arithmetic is the crate named in algo.toml. Interface: the statement
//! is the message, the witness is empty, `prove` returns the commitment followed by the opening, and `verify` opens it.
//! Statistically hiding, binding under collision resistance.

use nextssl_core::{EntropySource, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha256};

/// Bytes of the random string x, of the Toeplitz matrix (1023 bits) and of a hash.
const X: usize = 96;
const T: usize = 128;
const H: usize = 32;
const LABEL: &[u8] = b"nextssl-commit-halevi-micali-v1";

fn bit(b: &[u8], i: usize) -> u8 {
    b[i / 8] >> (7 - i % 8) & 1
}

/// A x over GF(2): row r of the 256 x 768 matrix is bits r .. r + 768 of `t`.
fn universal(t: &[u8], x: &[u8]) -> [u8; H] {
    let mut o = [0u8; H];
    for r in 0..8 * H {
        let v = (0..8 * X).fold(0, |a, c| a ^ (bit(t, r + c) & bit(x, c)));
        o[r / 8] |= v << (7 - r % 8);
    }
    o
}

/// y = H(x), the matrix A, and b with A x + b = H(message).
fn commit(msg: &[u8], t: &[u8], x: &[u8]) -> Vec<u8> {
    let y = Sha256::new_with_prefix(LABEL).chain_update(x).finalize();
    let mut b = universal(t, x);
    b.iter_mut()
        .zip(Sha256::digest(msg))
        .for_each(|(b, m)| *b ^= m);
    [&y[..], t, &b].concat()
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
    let mut x = Zeroizing::new([0u8; X]);
    let mut t = [0u8; T];
    rng.fill(&mut x[..])?;
    rng.fill(&mut t)?;
    t[T - 1] &= 0xFE;
    Ok([&commit(statement, &t, &x[..])[..], &x[..]].concat())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    Len::fixed(0).check("setup", setup.len())?;
    Len::fixed(H + T + H + X).check("proof", proof.len())?;
    let (c, x) = proof.split_at(H + T + H);
    let t = &c[H..H + T];
    Ok(t[T - 1] & 1 == 0 && commit(statement, t, x) == c)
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
