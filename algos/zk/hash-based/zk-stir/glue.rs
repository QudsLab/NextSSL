//! STIR low-degree test over the scalar field of BLS12-381. The scheme steps follow WizardOfMenlo/stir commit
//! 51064ebd4566, src/stir/prover.rs and src/stir/verifier.rs, without proof of work; the big-number or group arithmetic
//! is the crate named in algo.toml. Statement: root of the Merkle tree over the fibres of the fourth power map, for a
//! polynomial with 1024 coefficients on the subgroup of order 4096. Witness: the coefficients. The proof is not
//! zero-knowledge.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-stir-v1";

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

/// Coefficients; the domain at the start is four times as large and halves in every round, while the degree falls by four.
const DEGREE: usize = 1024;
const START: usize = 4 * DEGREE;
/// Queries to the first, second and last function: rates 1/4, 1/8 and 1/16 (conjectured soundness up to capacity).
const QUERIES: [usize; 3] = [64, 43, 32];

/// Root of the next function, its value at a point outside the domain, openings of the function before.
type Round = (Hash, Fr, Vec<Opening>);

/// Domain number `i`: apart from the fourth powers of the one before.
fn place(i: usize) -> Result<Domain> {
    let w = domain(START, Fr::ONE)?.element(1);
    domain(START >> i, if i == 0 { Fr::ONE } else { w })
}

fn fibres(v: &[Fr]) -> Vec<Vec<Fr>> {
    let n = v.len() / 4;
    (0..n)
        .map(|i| (0..4).map(|j| v[i + j * n]).collect())
        .collect()
}

/// Value at `x` of the polynomial through the points.
fn through(p: &[(Fr, Fr)], x: Fr) -> Option<Fr> {
    let mut s = Fr::ZERO;
    for (i, (a, y)) in p.iter().enumerate() {
        let others = p.iter().enumerate().filter(|(j, _)| *j != i);
        let (n, d) = others.fold((Fr::ONE, Fr::ONE), |(n, d), (_, (b, _))| {
            (n * (x - b), d * (*a - b))
        });
        s += *y * n * d.inverse()?;
    }
    Some(s)
}

/// Different places below `n`, in the order in which they come.
fn places(ch: &mut Channel, t: usize, n: usize) -> Vec<usize> {
    let mut o = Vec::new();
    for _ in 0..t {
        let i = ch.index(n);
        if !o.contains(&i) {
            o.push(i);
        }
    }
    o
}

/// The function of round `i` from the committed values: without the known points, and with the degree corrected.
struct Virtual {
    known: Vec<(Fr, Fr)>,
    shift: Fr,
}

impl Virtual {
    fn value(&self, y: Fr, x: Fr) -> Option<Fr> {
        if self.known.is_empty() {
            return Some(y);
        }
        let zero: Fr = self.known.iter().map(|(a, _)| x - a).product();
        let scale = (0..=self.known.len()).fold(Fr::ZERO, |s, _| s * self.shift * x + Fr::ONE);
        Some((y - through(&self.known, x)?) * zero.inverse()? * scale)
    }
    /// The folded function at the fourth power of `d[i]`.
    fn folded(&self, leaf: &[Fr], d: &Domain, i: usize, r: Fr) -> Option<Fr> {
        let xs = (0..4).map(|j| d.element(i + j * d.size() / 4));
        let p = xs
            .zip(leaf)
            .map(|(x, y)| Some((x, self.value(*y, x)?)))
            .collect::<Option<Vec<_>>>()?;
        through(&p, r)
    }
}

fn value(f: &[Fr], x: Fr) -> Fr {
    f.iter().rev().fold(Fr::ZERO, |v, c| v * x + c)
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
    let want: Hash = all(statement)?;
    let f: Zeroizing<Vec<Fr>> = Zeroizing::new(all(witness)?);
    if f.len() != DEGREE {
        return Err(Error::InvalidInput("wrong number of coefficients"));
    }
    let mut leaves = fibres(&place(0)?.fft(&f));
    let mut t = tree(&leaves);
    if root(&t) != want {
        return Err(Error::InvalidInput(
            "the witness does not open the commitment",
        ));
    }
    let mut ch = Channel::new(&[statement]);
    let mut r = ch.challenge();
    let mut now = Virtual {
        known: Vec::new(),
        shift: Fr::ZERO,
    };
    let mut rounds: Vec<Round> = Vec::new();
    for (i, queries) in QUERIES.into_iter().enumerate() {
        let d = place(i)?;
        // the folded polynomial from its values
        let v = leaves
            .iter()
            .enumerate()
            .map(|(k, l)| now.folded(l, &d, k, r))
            .collect::<Option<Vec<_>>>();
        let four = domain(d.size() / 4, d.element(0).pow([4]))?;
        let mut g = four.ifft(&v.ok_or(Error::Backend("bad challenge"))?);
        g.truncate(DEGREE >> (2 * i + 2));
        let reveal = |l: &[Vec<Fr>], t: &Tree, p: &[usize]| {
            p.iter().map(|k| (l[*k].clone(), path(t, *k))).collect()
        };
        if i + 1 == QUERIES.len() {
            ch.absorb(&g);
            let p = places(&mut ch, queries, d.size() / 4);
            let last: Vec<Opening> = reveal(&leaves, &t, &p);
            return Ok(enc(&(rounds, g, last)).to_vec());
        }
        let next = fibres(&place(i + 1)?.fft(&g));
        let up = tree(&next);
        ch.absorb(&root(&up));
        let z = ch.challenge();
        let y = value(&g, z);
        ch.absorb(&y);
        let shift = ch.challenge();
        r = ch.challenge();
        let p = places(&mut ch, queries, d.size() / 4);
        rounds.push((root(&up), y, reveal(&leaves, &t, &p)));
        let mut known = vec![(z, y)];
        known.extend(
            p.iter()
                .map(|k| (four.element(*k), value(&g, four.element(*k)))),
        );
        now = Virtual { known, shift };
        (leaves, t) = (next, up);
    }
    Err(Error::Backend("no last round"))
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    Len::fixed(0).check("setup", setup.len())?;
    let mut root: Hash = all(statement)?;
    let (rounds, g, last): (Vec<Round>, Vec<Fr>, Vec<Opening>) = all(proof)?;
    if rounds.len() + 1 != QUERIES.len() || g.len() != DEGREE >> (2 * QUERIES.len()) {
        return Ok(false);
    }
    let mut ch = Channel::new(&[statement]);
    let mut r = ch.challenge();
    let mut now = Virtual {
        known: Vec::new(),
        shift: Fr::ZERO,
    };
    // the folded values at the places
    let answers = |now: &Virtual, root: &Hash, d: &Domain, r: Fr, p: &[usize], o: &[Opening]| {
        let n = d.size() / 4;
        let one = |(k, o): (&usize, &Opening)| {
            let good = o.0.len() == 4 && leads(root, n, *k, o);
            let y = if good {
                now.folded(&o.0, d, *k, r)?
            } else {
                return None;
            };
            Some((d.element(*k).pow([4]), y))
        };
        if p.len() == o.len() {
            p.iter().zip(o).map(one).collect::<Option<Vec<_>>>()
        } else {
            None
        }
    };
    for (i, (next, y, o)) in rounds.iter().enumerate() {
        let d = place(i)?;
        ch.absorb(next);
        let z = ch.challenge();
        ch.absorb(y);
        let (shift, challenge) = (ch.challenge(), ch.challenge());
        let p = places(&mut ch, QUERIES[i], d.size() / 4);
        let Some(a) = answers(&now, &root, &d, r, &p, o) else {
            return Ok(false);
        };
        let mut known = vec![(z, *y)];
        known.extend(a);
        now = Virtual { known, shift };
        r = challenge;
        root = *next;
    }
    ch.absorb(&g);
    let i = rounds.len();
    let d = place(i)?;
    let p = places(&mut ch, QUERIES[i], d.size() / 4);
    let a = answers(&now, &root, &d, r, &p, &last);
    Ok(a.is_some_and(|a| a.iter().all(|(x, y)| value(&g, *x) == *y)))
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
