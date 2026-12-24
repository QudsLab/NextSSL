//! DEEP-FRI low-degree test over the scalar field of BLS12-381. The scheme steps follow the paper (protocol 5.1,
//! folding by two) on top of scipr-lab/libiop commit a2ed2ec2f3e8, libiop/protocols/ldt/fri/fri_ldt.tcc; the big-number
//! or group arithmetic is the crate named in algo.toml. Statement: logarithm m of the degree bound (4 bytes, little
//! endian) and the root of the Merkle tree over the pairs f(x), f(-x) on the subgroup of order 2^(m + 2). Witness: the
//! 2^m coefficients. The proof is not zero-knowledge: it opens values of the polynomial. 128 queries at rate 1/4.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-deep-fri-v1";

type Hash = [u8; 32];

fn hash(parts: &[&[u8]]) -> Hash {
    let mut h = [0u8; 32];
    h.copy_from_slice(&digest(parts)[..32]);
    h
}

/// The transcript: absorbs what the prover sends, gives the challenges.
struct Channel(Hash);

impl Channel {
    fn new(parts: &[&[u8]]) -> Self {
        Self(hash(&[b"start", &hash(parts)]))
    }
    fn absorb<T: Wire>(&mut self, x: &T) {
        self.0 = hash(&[b"absorb", &self.0, &enc(x)]);
    }
    fn challenge(&mut self) -> Fr {
        self.0 = hash(&[b"next", &self.0]);
        scalar(&[b"challenge", &self.0])
    }
    /// Below `n`, a power of two.
    fn index(&mut self, n: usize) -> usize {
        self.0 = hash(&[b"next", &self.0]);
        self.0[..8]
            .iter()
            .rev()
            .fold(0, |a, b| a << 8 | u64::from(*b)) as usize
            % n
    }
}

/// Size of the domain divided by the degree bound.
const RATE: usize = 4;

/// A leaf with its path to the root.
type Opening = (Vec<Fr>, Vec<Hash>);
type Tree = Vec<Vec<Hash>>;

fn tree(leaves: &[Vec<Fr>]) -> Tree {
    let mut t = vec![leaves
        .iter()
        .map(|l| hash(&[b"leaf", &enc(l)]))
        .collect::<Vec<_>>()];
    while t[t.len() - 1].len() > 1 {
        let up = t[t.len() - 1]
            .chunks(2)
            .map(|c| hash(&[b"node", &c[0], &c[1]]))
            .collect();
        t.push(up);
    }
    t
}

fn root(t: &Tree) -> Hash {
    t[t.len() - 1][0]
}

fn path(t: &Tree, i: usize) -> Vec<Hash> {
    t[..t.len() - 1]
        .iter()
        .enumerate()
        .map(|(k, l)| l[i >> k ^ 1])
        .collect()
}

/// Is this leaf number `i` of the tree with `n` leaves?
fn leads(root: &Hash, n: usize, i: usize, (leaf, path): &Opening) -> bool {
    let mut h = hash(&[b"leaf", &enc(leaf)]);
    for (k, p) in path.iter().enumerate() {
        h = if i >> k & 1 == 0 {
            hash(&[b"node", &h, p])
        } else {
            hash(&[b"node", p, &h])
        };
    }
    path.len() == n.ilog2() as usize && h == *root
}

type Domain = Radix2EvaluationDomain<Fr>;

/// The powers of the root of order `n`, times `offset`.
fn domain(n: usize, offset: Fr) -> Result<Domain> {
    let d = Domain::new(n).and_then(|d| d.get_coset(offset));
    d.ok_or(Error::InvalidInput("too large"))
}

/// The value of the folded function: f(x) = a, f(-x) = b.
fn fold(a: Fr, b: Fr, x: Fr, r: Fr) -> Option<Fr> {
    Some((a + b + r * (a - b) * x.inverse()?) * Fr::from(2u64).inverse()?)
}

/// Roots, values of the folded parts at the outside points, constant, queries.
type Proof = (Vec<Hash>, Vec<Vec<Fr>>, Fr, Vec<Vec<Opening>>);

/// The next value: folded, then divided by y - z after taking away what the folded polynomial is at the outside point z.
fn next(v: [Fr; 2], x: Fr, r: Fr, outside: Option<(Fr, [Fr; 2])>) -> Option<Fr> {
    let y = fold(v[0], v[1], x, r)?;
    match outside {
        Some((z, [a, b])) => Some((y - a - r * b) * (x * x - z).inverse()?),
        None => Some(y),
    }
}

fn value(f: &[Fr], x: Fr) -> Fr {
    f.iter().rev().fold(Fr::ZERO, |v, c| v * x + c)
}
/// Every query halves the chance of a word that is far from all polynomials.
const QUERIES: usize = 128;

/// Logarithm of the degree bound, root of the tree over the pairs f(x), f(-x).
type Claim = (u32, Hash);

fn load(statement: &[u8]) -> Result<(usize, Hash)> {
    let (m, root): Claim = all(statement)?;
    if !(1..=20).contains(&m) {
        return Err(Error::InvalidInput("the degree bound must be 2^1 to 2^20"));
    }
    Ok((RATE << m, root))
}

/// The byte format of keys and ciphertexts: fixed-size values one after the other, lists with a 64-bit length.
trait Wire: Sized {
    fn write(&self, out: &mut Vec<u8>);
    fn read(b: &mut &[u8]) -> Result<Self>;
}

/// Compressed points (checked to be in the prime-order subgroup), target group elements and scalars.
macro_rules! wire {
    ($($t:ty)*) => {$(
        impl Wire for $t {
            fn write(&self, out: &mut Vec<u8>) {
                // writing to a vector cannot fail
                let _ = self.serialize_compressed(out);
            }
            fn read(b: &mut &[u8]) -> Result<Self> {
                Self::deserialize_compressed(b).map_err(|_| Error::InvalidInput("malformed group element or number"))
            }
        }
    )*};
}
wire!(Fr u32);

impl<T: Wire> Wire for Vec<T> {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        self.iter().for_each(|x| x.write(out));
    }
    fn read(b: &mut &[u8]) -> Result<Self> {
        let bad = Error::InvalidInput("malformed list");
        let Some((n, rest)) = b.split_first_chunk::<8>() else {
            return Err(bad);
        };
        *b = rest;
        // every item takes at least one byte
        match usize::try_from(u64::from_le_bytes(*n)) {
            Ok(n) if n <= b.len() => (0..n).map(|_| T::read(b)).collect(),
            _ => Err(bad),
        }
    }
}

impl<const N: usize> Wire for [u8; N] {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
    fn read(b: &mut &[u8]) -> Result<Self> {
        let (v, rest) = b
            .split_first_chunk::<N>()
            .ok_or(Error::InvalidInput("too short"))?;
        *b = rest;
        Ok(*v)
    }
}

macro_rules! wire_tuple {
    ($($t:ident $i:tt)*) => {
        impl<$($t: Wire),*> Wire for ($($t,)*) {
            fn write(&self, out: &mut Vec<u8>) {
                $(self.$i.write(out);)*
            }
            fn read(b: &mut &[u8]) -> Result<Self> {
                Ok(($($t::read(b)?,)*))
            }
        }
    };
}
wire_tuple!(A 0 B 1);
wire_tuple!(A 0 B 1 C 2);
wire_tuple!(A 0 B 1 C 2 D 3);
wire_tuple!(A 0 B 1 C 2 D 3 E 4);

fn enc<T: Wire>(x: &T) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::new());
    x.write(&mut v);
    v
}

/// Reads one value from the front of `b`.
fn dec<T: Wire>(b: &mut &[u8]) -> Result<T> {
    T::read(b)
}

/// Reads a value that must fill `b`.
fn all<T: Wire>(mut b: &[u8]) -> Result<T> {
    let v = dec(&mut b)?;
    if !b.is_empty() {
        return Err(Error::InvalidInput("trailing bytes"));
    }
    Ok(v)
}

/// Every part with its length in front.
fn join(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(&(p.len() as u32).to_be_bytes());
        v.extend_from_slice(p);
    }
    v
}

fn digest(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha512::new();
    h.update(join(&[LABEL]));
    h.update(join(parts));
    Zeroizing::new(h.finalize().into())
}

/// A number modulo the group order from a hash.
fn scalar(parts: &[&[u8]]) -> Fr {
    Fr::from_le_bytes_mod_order(&digest(parts)[..])
}

fn setup(params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    if !params.is_empty() {
        return Err(Error::InvalidInput("this proof has no parameters"));
    }
    let _ = rng;
    Ok(Vec::new())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    Len::fixed(0).check("setup", setup.len())?;
    let _ = rng;
    let (n, want) = load(statement)?;
    let f: Zeroizing<Vec<Fr>> = Zeroizing::new(all(witness)?);
    if f.len() != n / RATE {
        return Err(Error::InvalidInput("wrong number of coefficients"));
    }
    let values = domain(n, Fr::ONE)?.fft(&f);
    let mut ch = Channel::new(&[statement]);
    let (mut v, mut layers, mut roots, mut ends) = (values, Vec::new(), Vec::new(), Vec::new());
    while v.len() > RATE {
        let (half, d) = (v.len() / 2, domain(v.len(), Fr::ONE)?);
        let leaves: Vec<Vec<Fr>> = (0..half).map(|i| vec![v[i], v[i + half]]).collect();
        let t = tree(&leaves);
        roots.push(root(&t));
        ch.absorb(&root(&t));
        // the last folding gives the constant itself
        let outside = (half > RATE).then(|| {
            let z = ch.challenge();
            let f = d.ifft(&v);
            let part =
                |k: usize| value(&f.iter().skip(k).step_by(2).copied().collect::<Vec<_>>(), z);
            let v = [part(0), part(1)];
            ch.absorb(&v.to_vec());
            ends.push(v.to_vec());
            (z, v)
        });
        let r = ch.challenge();
        let step = |i: usize| {
            next([v[i], v[i + half]], d.element(i), r, outside)
                .ok_or(Error::Backend("bad challenge"))
        };
        v = (0..half).map(step).collect::<Result<Vec<_>>>()?;
        layers.push((leaves, t));
    }
    if roots[0] != want {
        return Err(Error::InvalidInput(
            "the witness does not open the commitment",
        ));
    }
    ch.absorb(&v[0]);
    let mut queries: Vec<Vec<Opening>> = Vec::new();
    for _ in 0..QUERIES {
        let i = ch.index(n / 2);
        queries.push(
            layers
                .iter()
                .map(|(l, t)| (l[i % l.len()].clone(), path(t, i % l.len())))
                .collect(),
        );
    }
    Ok(enc(&(roots, ends, v[0], queries)).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    Len::fixed(0).check("setup", setup.len())?;
    let (n, want) = load(statement)?;
    let (roots, ends, last, queries): Proof = all(proof)?;
    let rounds = (n / RATE).ilog2() as usize;
    if roots.len() != rounds
        || ends.len() != rounds - 1
        || ends.iter().any(|e| e.len() != 2)
        || roots[0] != want
    {
        return Ok(false);
    }
    let mut ch = Channel::new(&[statement]);
    let mut challenges = Vec::new();
    for (k, r) in roots.iter().enumerate() {
        ch.absorb(r);
        let outside = ends.get(k).map(|v| {
            let z = ch.challenge();
            ch.absorb(v);
            (z, [v[0], v[1]])
        });
        challenges.push((outside, ch.challenge()));
    }
    ch.absorb(&last);
    if queries.len() != QUERIES || queries.iter().any(|q| q.len() != rounds) {
        return Ok(false);
    }
    for q in &queries {
        let i = ch.index(n / 2);
        let mut want = None;
        for (k, (o, (outside, r))) in q.iter().zip(&challenges).enumerate() {
            let (n, half) = (n >> k, n >> (k + 1));
            let at = i % half;
            if o.0.len() != 2
                || !leads(&roots[k], half, at, o)
                || want.is_some_and(|w| w != o.0[i % n / half])
            {
                return Ok(false);
            }
            want = next(
                [o.0[0], o.0[1]],
                domain(n, Fr::ONE)?.element(at),
                *r,
                *outside,
            );
        }
        if want != Some(last) {
            return Ok(false);
        }
    }
    Ok(true)
}

struct S;

impl Zk for S {
    fn setup(&self, params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
        setup(params, rng)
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
        assert!(setup(&[], &mut Stream(8)).is_ok());
        assert!(!verify(&setup(&[], &mut Stream(8)).unwrap(), &[7; 40], &[9; 77]).unwrap_or(false));
    }

    #[test]
    fn every_part_counts() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = &j["vectors"][0];
        let [s, x, p] = ["setup_hex", "statement_hex", "proof_hex"].map(|k| unhex(&v[k]));
        assert!(verify(&s, &x, &p).unwrap());
        for i in (0..p.len()).step_by(p.len() / 60 + 1) {
            let mut p = p.clone();
            p[i] ^= 1;
            assert!(!verify(&s, &x, &p).unwrap_or(false), "byte {i}");
        }
    }
}
