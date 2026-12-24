//! Bao verified streaming of BLAKE3 trees. Follows the crate bao 0.13.1. Adapter: a proof that a part of a file belongs
//! to a BLAKE3 hash. The statement is the hash (32 bytes), the start and the length of the part (8 bytes each,
//! little-endian); the witness is the whole file (up to 16 MiB); the proof is a Bao slice, which contains the part and
//! the tree nodes around it. The setup is empty. It hides nothing.

use nextssl_core::{EntropySource, Error, Len, Params, Result, Zk};
use std::io::{Cursor, Read};

const FILE_MAX: usize = 1 << 24;
/// A slice of the whole file: 8 bytes of length, the data and 64 bytes per tree node.
const PROOF: Len = Len::range(8, 8 + FILE_MAX + FILE_MAX / 16);

/// Hash, start and length.
fn parse(statement: &[u8]) -> Result<(bao::Hash, u64, u64)> {
    Len::fixed(48).check("statement", statement.len())?;
    let n = |i: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&statement[i..i + 8]);
        u64::from_le_bytes(b)
    };
    let mut h = [0u8; 32];
    h.copy_from_slice(&statement[..32]);
    let (start, len) = (n(32), n(40));
    if start.checked_add(len).is_none() {
        return Err(Error::InvalidInput("the part ends after 2^64"));
    }
    Ok((h.into(), start, len))
}

fn slice(file: &[u8], start: u64, len: u64) -> Result<(bao::Hash, Vec<u8>)> {
    let (tree, hash) = bao::encode::outboard(file);
    let mut out = Vec::new();
    let mut e = bao::encode::SliceExtractor::new_outboard(
        Cursor::new(file),
        Cursor::new(&tree[..]),
        start,
        len,
    );
    e.read_to_end(&mut out)
        .map_err(|_| Error::Backend("bao slice"))?;
    Ok((hash, out))
}

/// The part of the file a checked slice holds; `None` when the slice is wrong or has extra bytes.
pub fn open(hash: &bao::Hash, start: u64, len: u64, proof: &[u8]) -> Option<Vec<u8>> {
    let mut rest = proof;
    let mut out = Vec::new();
    bao::decode::SliceDecoder::new(&mut rest, hash, start, len)
        .read_to_end(&mut out)
        .ok()?;
    rest.is_empty().then_some(out)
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
        nextssl_core::check_len("witness", witness.len(), 0, FILE_MAX)?;
        let (want, start, len) = parse(statement)?;
        let (hash, out) = slice(witness, start, len)?;
        if hash != want {
            return Err(Error::InvalidInput("the file does not have this hash"));
        }
        Ok(out)
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        Len::fixed(0).check("setup", setup.len())?;
        PROOF.check("proof", proof.len())?;
        let (hash, start, len) = parse(statement)?;
        Ok(open(&hash, start, len, proof).is_some())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Zk>> {
    Ok(Box::new(Alg))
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

    struct None0;
    impl EntropySource for None0 {
        fn fill(&mut self, _: &mut [u8]) -> Result<()> {
            Err(Error::EntropyFailure("not used"))
        }
    }

    /// The slice vectors of the project; its files are the little-endian numbers 1, 2, 3, ...
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let n = |x: &serde_json::Value| x.as_u64().unwrap();
            let size = n(&v["input_len"]) as usize;
            let file: Vec<u8> = (1u32..).flat_map(u32::to_le_bytes).take(size).collect();
            for s in v["slices"].as_array().unwrap() {
                let (start, len) = (n(&s["start"]), n(&s["len"]));
                let st = [
                    unhex(&v["hash_hex"]),
                    start.to_le_bytes().to_vec(),
                    len.to_le_bytes().to_vec(),
                ]
                .concat();
                let mut p = Alg.prove(b"", &st, &file, &mut None0).unwrap();
                assert_eq!(p.len() as u64, n(&s["output_len"]));
                assert_eq!(blake3::hash(&p).as_bytes()[..], unhex(&s["blake3_hex"]));
                assert!(Alg.verify(b"", &st, &p).unwrap());
                let (h, a, l) = parse(&st).unwrap();
                let end = size.min((start + len) as usize);
                assert_eq!(
                    open(&h, a, l, &p).unwrap(),
                    file[end.min(start as usize)..end]
                );
                for c in s["corruptions"].as_array().unwrap() {
                    let c = n(c) as usize;
                    p[c] ^= 1;
                    assert!(!Alg.verify(b"", &st, &p).unwrap(), "{} {c}", v["id"]);
                    p[c] ^= 1;
                }
                p.push(0);
                assert!(!Alg.verify(b"", &st, &p).unwrap());
            }
        }
    }
}
