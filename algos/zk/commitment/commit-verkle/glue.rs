//! Verkle tree (width 256, IPA multipoint argument over banderwagon). All tree and proof code is rust-verkle, kept in
//! `upstream/`. No trusted setup. Not constant time: keys and values of a state tree are public.
//!
//! * statement: root commitment (32 bytes), then 1..=256 records of 65 bytes, keys strictly ascending:
//!   key (32), present (1 byte, 0 or 1), value (32, all zero when absent).
//! * witness (prover only): the whole tree as 1..=4096 pairs of 64 bytes: key (32), value (32), keys strictly ascending.
//! * proof: the upstream `VerkleProof` encoding.

#[cfg(all(test, target_family = "wasm"))]
extern crate self as tempfile;
// The upstream crates name each other; here they are one crate.
extern crate self as banderwagon;
extern crate self as ipa_multipoint;
extern crate self as verkle_db;
extern crate self as verkle_trie;

#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/banderwagon/src/lib.rs"]
mod bw;

#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/verkle-db/src/lib.rs"]
mod vdb;

#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/verkle-trie/src/lib.rs"]
mod vt;

#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/ipa-multipoint/src/committer.rs"]
pub mod committer;
#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/ipa-multipoint/src/crs.rs"]
pub mod crs;
#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/ipa-multipoint/src/default_crs.rs"]
mod default_crs;
#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/ipa-multipoint/src/ipa.rs"]
pub mod ipa;
#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/ipa-multipoint/src/lagrange_basis.rs"]
pub mod lagrange_basis;
#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/ipa-multipoint/src/math_utils.rs"]
pub mod math_utils;
#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/ipa-multipoint/src/multiproof.rs"]
pub mod multiproof;
#[allow(clippy::all, warnings)]
#[rustfmt::skip]
#[path = "upstream/ipa-multipoint/src/transcript.rs"]
pub mod transcript;

pub(crate) type IOResult<T> = std::io::Result<T>;
pub(crate) type IOError = std::io::Error;
pub(crate) type IOErrorKind = std::io::ErrorKind;

// `banderwagon::X`, `verkle_db::X` and `crate::X` in the upstream files all name the root of this crate.
pub use bw::*;
pub use vdb::*;
pub(crate) use vt::group_to_field;
pub use vt::*;

use std::collections::BTreeSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;

use nextssl_core::{EntropySource, Error, Len, Params, Result, Zk};

use committer::{Committer, DefaultCommitter};
use database::memory_db::MemoryDb;
use proof::{prover, VerkleProof};

const MAX_OPENED: usize = 256;
const MAX_LEAVES: usize = 4096;
const RECORD: usize = 65;
/// Bytes of the multipoint proof: one commitment, 8 rounds of two points, one scalar.
const ARGUMENT: usize = 32 * 18;

/// The committer tables are large and take seconds to build: built once and shared.
struct Shared(&'static DefaultCommitter);

impl Committer for Shared {
    fn commit_lagrange(&self, evaluations: &[Fr]) -> Element {
        self.0.commit_lagrange(evaluations)
    }
    fn scalar_mul(&self, value: Fr, lagrange_index: usize) -> Element {
        self.0.scalar_mul(value, lagrange_index)
    }
}

fn committer() -> Shared {
    static C: OnceLock<DefaultCommitter> = OnceLock::new();
    Shared(C.get_or_init(|| DefaultCommitter::new(&constants::new_crs().G)))
}

fn root_bytes(root: &Element) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    root.serialize_compressed(&mut out[..])
        .map_err(|_| Error::Backend("cannot serialize the root"))?;
    Ok(out)
}

type Opening = (Vec<[u8; 32]>, Vec<Option<[u8; 32]>>);

fn take32(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&b[..32]);
    out
}

fn ascending(keys: &[[u8; 32]]) -> Result<()> {
    if keys.windows(2).all(|w| w[0] < w[1]) {
        Ok(())
    } else {
        Err(Error::InvalidInput("keys must be strictly ascending"))
    }
}

fn parse_statement(statement: &[u8]) -> Result<([u8; 32], Opening)> {
    let bad = Error::InvalidInput("statement: root (32 bytes) and 1..=256 records of 65 bytes");
    if statement.len() < 32 + RECORD
        || (statement.len() - 32) % RECORD != 0
        || (statement.len() - 32) / RECORD > MAX_OPENED
    {
        return Err(bad);
    }
    let (root, records) = statement.split_at(32);
    let mut keys = Vec::new();
    let mut values = Vec::new();
    for r in records.chunks_exact(RECORD) {
        keys.push(take32(r));
        values.push(match r[32] {
            0 if r[33..] == [0; 32] => None,
            1 => Some(take32(&r[33..])),
            _ => return Err(Error::InvalidInput("bad presence byte or absent value")),
        });
    }
    ascending(&keys)?;
    Ok((take32(root), (keys, values)))
}

/// Checks the framing of the upstream encoding before upstream reads it: its reader trusts the length fields
/// and the multipoint parser asserts on a wrong length.
fn check_framing(proof: &[u8], keys: &[[u8; 32]]) -> Result<()> {
    fn count(b: &mut &[u8], max: usize, size: usize) -> Result<usize> {
        let bad = Error::InvalidInput("malformed verkle proof");
        if b.len() < 4 {
            return Err(bad);
        }
        let (n, rest) = b.split_at(4);
        let n = u32::from_le_bytes([n[0], n[1], n[2], n[3]]) as usize;
        if n > max || rest.len() < n * size {
            return Err(bad);
        }
        *b = rest;
        Ok(n)
    }
    let bad = Error::InvalidInput("malformed verkle proof");
    let stems: BTreeSet<&[u8]> = keys.iter().map(|k| &k[..31]).collect();
    let mut b = proof;
    let n = count(&mut b, MAX_OPENED, 31)?;
    b = &b[n * 31..];
    let n = count(&mut b, MAX_OPENED, 1)?;
    // one byte per stem: depth in the high bits (1..=31), extension status in the low two (0..=2)
    if n != stems.len()
        || b[..n]
            .iter()
            .any(|d| d & 3 == 3 || !(1..=31).contains(&(d >> 3)))
    {
        return Err(bad);
    }
    b = &b[n..];
    let n = count(&mut b, MAX_OPENED * 34, 32)?;
    if b.len() != n * 32 + ARGUMENT {
        return Err(bad);
    }
    Ok(())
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
        _rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        Len::fixed(0).check("setup", setup.len())?;
        let (root, (keys, values)) = parse_statement(statement)?;
        if witness.is_empty() || witness.len() % 64 != 0 || witness.len() / 64 > MAX_LEAVES {
            return Err(Error::InvalidInput("witness: 1..=4096 pairs of 64 bytes"));
        }
        let leaves: Vec<([u8; 32], [u8; 32])> = witness
            .chunks_exact(64)
            .map(|p| (take32(p), take32(&p[32..])))
            .collect();
        ascending(&leaves.iter().map(|l| l.0).collect::<Vec<_>>())?;

        let mut trie = Trie::new(Config {
            db: MemoryDb::new(),
            committer: committer(),
        });
        trie.insert(leaves.into_iter());
        if root_bytes(&trie.root_commitment())? != root {
            return Err(Error::InvalidInput(
                "the root is not the root of the witness",
            ));
        }
        if keys.iter().zip(&values).any(|(k, v)| trie.get(*k) != *v) {
            return Err(Error::InvalidInput("a value does not match the witness"));
        }
        let proof = catch_unwind(AssertUnwindSafe(|| {
            prover::create_verkle_proof(&trie.storage, keys)
        }))
        .map_err(|_| Error::Backend("panic inside the upstream crate"))?
        .map_err(|_| Error::Backend("upstream could not create the proof"))?;
        let mut out = Vec::new();
        proof
            .write(&mut out)
            .map_err(|_| Error::Backend("cannot serialize the proof"))?;
        Ok(out)
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        Len::fixed(0).check("setup", setup.len())?;
        let (root, (keys, values)) = parse_statement(statement)?;
        let root = Element::from_bytes(&root)
            .ok_or(Error::InvalidInput("the root is not a group element"))?;
        check_framing(proof, &keys)?;
        let proof =
            VerkleProof::read(proof).map_err(|_| Error::InvalidInput("malformed verkle proof"))?;
        // upstream asserts that hints and commitments agree; such a panic means the proof is not valid
        Ok(catch_unwind(AssertUnwindSafe(|| proof.check(keys, values, root).0)).unwrap_or(false))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Zk>> {
    Ok(Box::new(Alg))
}

/// Stand-in for the `tempfile` crate, which needs a file system: one upstream unit test creates a directory and never
/// uses it.
#[cfg(all(test, target_family = "wasm"))]
pub fn tempdir() -> std::result::Result<(), ()> {
    Ok(())
}

#[cfg(test)]
mod nextssl_tests {
    use super::*;

    struct NoEntropy;
    impl EntropySource for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Result<()> {
            Err(Error::EntropyFailure("not needed"))
        }
    }

    fn list(v: &serde_json::Value) -> Vec<[u8; 32]> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| take32(&hex::decode(s.as_str().unwrap()).unwrap()))
            .collect()
    }

    #[test]
    fn published_root_and_proofs() {
        let kat: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = &kat["vectors"][0];
        let (keys, values) = (list(&v["keys"]), list(&v["values"]));
        let root = hex::decode(v["root"].as_str().unwrap()).unwrap();
        let witness: Vec<u8> = keys
            .iter()
            .zip(&values)
            .flat_map(|(k, v)| [*k, *v].concat())
            .collect();
        // three present keys and one absent key
        let mut statement = root.clone();
        for i in [0, 1, 3] {
            statement.extend_from_slice(&keys[i]);
            statement.push(1);
            statement.extend_from_slice(&values[i]);
        }
        statement.extend_from_slice(&[0xff; 32]);
        statement.extend_from_slice(&[0; 33]);

        let proof = Alg
            .prove(&[], &statement, &witness, &mut NoEntropy)
            .unwrap();
        assert!(Alg.verify(&[], &statement, &proof).unwrap());

        let mut wrong = statement.clone();
        wrong[32 + 33] ^= 1; // first value
        assert!(!Alg.verify(&[], &wrong, &proof).unwrap());
        assert!(Alg.prove(&[], &wrong, &witness, &mut NoEntropy).is_err());
        for i in (0..proof.len()).step_by(37) {
            let mut p = proof.clone();
            p[i] ^= 1;
            assert!(
                !Alg.verify(&[], &statement, &p).unwrap_or(false),
                "byte {i}"
            );
        }
        for n in [0, 3, 4, 40, proof.len() - 1] {
            assert!(Alg.verify(&[], &statement, &proof[..n]).is_err());
        }
        assert!(Alg.verify(&[], &statement, &[0xff; 64]).is_err());
        assert!(Alg.verify(&[], &statement[..40], &proof).is_err());
    }
}
