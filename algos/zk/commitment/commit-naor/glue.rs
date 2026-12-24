//! Naor bit commitment from a pseudorandom generator (ChaCha20), applied to the 256 bits of SHA-256 of the message. The
//! scheme steps follow the paper; the generator is the ChaCha20 keystream under the seed; the big-number or group
//! arithmetic is the crate named in algo.toml. Interface: the statement is the message, the witness is empty, `prove`
//! returns the commitment followed by the opening, and `verify` opens it. Setup: the 96-byte string of the receiver.
//! Statistically binding.

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha256};

/// Seed bytes, and output bytes of the generator: three times the seed.
const N: usize = 32;
const M: usize = 3 * N;
const BITS: usize = 256;

/// G(seed), xored with the receiver's string when the bit is 1.
fn commit(seed: &[u8], bit: bool, string: &[u8]) -> Result<[u8; M]> {
    let mut o = [0u8; M];
    let mut g =
        ChaCha20::new_from_slices(seed, &[0; 12]).map_err(|_| Error::Backend("ChaCha20 setup"))?;
    g.apply_keystream(&mut o);
    if bit {
        o.iter_mut().zip(string).for_each(|(o, r)| *o ^= r);
    }
    Ok(o)
}

/// The commitments of all bits of the message hash.
fn all(setup: &[u8], msg: &[u8], seeds: &[u8]) -> Result<Vec<u8>> {
    let h = Sha256::digest(msg);
    let mut c = Vec::with_capacity(BITS * (M + N));
    for (i, s) in seeds.chunks(N).enumerate() {
        c.extend_from_slice(&commit(s, h[i / 8] >> (7 - i % 8) & 1 == 1, setup)?);
    }
    Ok(c)
}

fn setup(rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let mut r = vec![0u8; M];
    rng.fill(&mut r)?;
    Ok(r)
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    Len::fixed(M).check("setup", setup.len())?;
    Len::fixed(0).check("witness", witness.len())?;
    let mut seeds = Zeroizing::new(vec![0u8; BITS * N]);
    rng.fill(&mut seeds)?;
    let mut c = all(setup, statement, &seeds)?;
    c.extend_from_slice(&seeds);
    Ok(c)
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    Len::fixed(M).check("setup", setup.len())?;
    Len::fixed(BITS * (M + N)).check("proof", proof.len())?;
    let (c, seeds) = proof.split_at(BITS * M);
    Ok(all(setup, statement, seeds)? == c)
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
