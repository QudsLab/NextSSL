//! WHIR multilinear polynomial commitment. The scheme steps follow WizardOfMenlo/whir commit c6512dc06439,
//! src/whir/prover.rs, round.rs and verifier.rs, without proof of work and without the masks for zero knowledge; the
//! big-number or group arithmetic is the crate named in algo.toml. Statement: root of the tree, point (10 coordinates;
//! bit k of the index belongs to coordinate k) and value. The tree is over the fibres of the fourth power map on the
//! subgroup of order 4096. Witness: the 1024 values on the corners of the cube.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-whir-v1";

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

/// Values at `r` of the Lagrange polynomials for the points 0, ..., n - 1.
fn weights(n: usize, r: Fr) -> Vec<Fr> {
    let point = |i: usize| Fr::from(i as u64);
    let one = |i: usize| {
        let others = (0..n).filter(|j| *j != i);
        let (a, b) = others.fold((Fr::ONE, Fr::ONE), |(a, b), j| {
            (a * (r - point(j)), b * (point(i) - point(j)))
        });
        // the points are distinct
        a * b.inverse().unwrap_or(Fr::ZERO)
    };
    (0..n).map(one).collect()
}

fn dots(a: &[Fr], b: &[Fr]) -> Fr {
    a.iter().zip(b).map(|(a, b)| *a * b).sum()
}

/// Fixes the first coordinate (the lowest bit of the index) of a table over the cube.
fn bind(t: &mut Vec<Fr>, r: Fr) {
    *t = t.chunks(2).map(|c| c[0] + r * (c[1] - c[0])).collect();
}

/// eq(x, i) for every corner i of the cube; bit k of i belongs to x[k].
fn corners(x: &[Fr]) -> Vec<Fr> {
    let mut o = vec![Fr::ONE];
    for x in x {
        let high: Vec<Fr> = o.iter().map(|v| *v * x).collect();
        o.iter_mut().zip(&high).for_each(|(v, h)| *v -= h);
        o.extend(high);
    }
    o
}

/// Coordinates; the domain at the start is four times as large as the cube and halves in every round, while two
/// coordinates are folded.
const VARS: usize = 10;
const START: usize = 4 << VARS;
/// Queries to the first, second and last function: rates 1/4, 1/8 and 1/16 (conjectured soundness up to capacity).
const QUERIES: [usize; 3] = [64, 43, 32];

/// Root of the tree over the fibres of the fourth power map, point, value.
type Claim = (Hash, Vec<Fr>, Fr);
/// Sumcheck messages, root of the next function, its value at a point outside the domain, openings of the one before.
type Round = (Vec<Vec<Fr>>, Hash, Fr, Vec<Opening>);
/// Rounds; last sumcheck messages, last polynomial, openings.
type Proof = (Vec<Round>, (Vec<Vec<Fr>>, Vec<Fr>, Vec<Opening>));

fn load(statement: &[u8]) -> Result<Claim> {
    let c: Claim = all(statement)?;
    if c.1.len() != VARS {
        return Err(Error::InvalidInput("the point needs 10 coordinates"));
    }
    Ok(c)
}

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

/// x, x^2, x^4, ...: the point where the multilinear polynomial has the value of the univariate one at x.
fn squares(x: Fr, n: usize) -> Vec<Fr> {
    core::iter::successors(Some(x), |x| Some(x.square()))
        .take(n)
        .collect()
}

/// The coefficients from the values on the cube.
fn coefficients(mut f: Vec<Fr>) -> Vec<Fr> {
    for k in 0..f.len().ilog2() {
        for i in (0..f.len()).filter(|i| i >> k & 1 == 1) {
            let low = f[i ^ 1 << k];
            f[i] -= low;
        }
    }
    f
}

/// f(x) = a, f(-x) = b
fn fold(a: Fr, b: Fr, x: Fr, r: Fr) -> Option<Fr> {
    Some((a + b + r * (a - b) * x.inverse()?) * Fr::from(2u64).inverse()?)
}

/// The value at x^4 after two foldings, from the values at x, i x, -x, -i x.
fn twice(v: &[Fr], d: &Domain, k: usize, r: &[Fr]) -> Option<Fr> {
    let (x, y) = (d.element(k), d.element(k + d.size() / 4));
    fold(
        fold(v[0], v[2], x, r[0])?,
        fold(v[1], v[3], y, r[0])?,
        x.square(),
        r[1],
    )
}

/// Two rounds of sumcheck.
fn two(ch: &mut Channel, t: &mut [Vec<Fr>]) -> (Vec<Vec<Fr>>, Vec<Fr>) {
    let (mut messages, mut point) = (Vec::new(), Vec::new());
    for _ in 0..2 {
        let mut m = vec![Fr::ZERO; 3];
        for (a, b) in t[0].chunks(2).zip(t[1].chunks(2)) {
            let (da, db) = (a[1] - a[0], b[1] - b[0]);
            m[0] += a[0] * b[0];
            m[1] += a[1] * b[1];
            m[2] += (a[1] + da) * (b[1] + db);
        }
        ch.absorb(&m);
        let r = ch.challenge();
        t.iter_mut().for_each(|t| bind(t, r));
        messages.push(m);
        point.push(r);
    }
    (messages, point)
}

/// Adds the powers of `g` times the conditions "value y at the point" to weights and claim.
fn more(weights: &mut [Fr], claim: &mut Fr, conditions: &[(Vec<Fr>, Fr)], g: Fr) {
    let mut k = Fr::ONE;
    for (x, y) in conditions {
        k *= g;
        weights
            .iter_mut()
            .zip(corners(x))
            .for_each(|(w, c)| *w += k * c);
        *claim += k * y;
    }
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
    let (want, x, y) = load(statement)?;
    let f: Zeroizing<Vec<Fr>> = Zeroizing::new(all(witness)?);
    let mut claim = y;
    let mut t = [f.to_vec(), corners(&x)];
    if f.len() != 1 << VARS || dots(&f, &t[1]) != y {
        return Err(Error::InvalidInput(
            "the witness does not open the commitment",
        ));
    }
    let mut leaves = fibres(&place(0)?.fft(&coefficients(f.to_vec())));
    let mut now = tree(&leaves);
    if root(&now) != want {
        return Err(Error::InvalidInput(
            "the witness does not open the commitment",
        ));
    }
    let mut ch = Channel::new(&[statement]);
    let mut rounds: Vec<Round> = Vec::new();
    for (i, queries) in QUERIES.into_iter().enumerate() {
        let d = place(i)?;
        let (messages, _) = two(&mut ch, &mut t);
        let reveal = |p: &[usize]| {
            p.iter()
                .map(|k| (leaves[*k].clone(), path(&now, *k)))
                .collect()
        };
        if i + 1 == QUERIES.len() {
            ch.absorb(&t[0]);
            let p = places(&mut ch, queries, d.size() / 4);
            let proof: Proof = (rounds, (messages, t[0].clone(), reveal(&p)));
            return Ok(enc(&proof).to_vec());
        }
        let g = coefficients(t[0].clone());
        let next = fibres(&place(i + 1)?.fft(&g));
        let up = tree(&next);
        ch.absorb(&root(&up));
        let n = g.len().ilog2() as usize;
        let outside = squares(ch.challenge(), n);
        let value = |x: &[Fr]| dots(&t[0], &corners(x));
        let y = value(&outside);
        ch.absorb(&y);
        let p = places(&mut ch, queries, d.size() / 4);
        let mut conditions = vec![(outside, y)];
        for k in &p {
            let x = squares(d.element(*k).pow([4]), n);
            let y = value(&x);
            conditions.push((x, y));
        }
        rounds.push((messages, root(&up), y, reveal(&p)));
        more(&mut t[1], &mut claim, &conditions, ch.challenge());
        (leaves, now) = (next, up);
    }
    Err(Error::Backend("no last round"))
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    Len::fixed(0).check("setup", setup.len())?;
    let (mut root, x, mut claim) = load(statement)?;
    let (rounds, (messages, f, last)): Proof = all(proof)?;
    if rounds.len() + 1 != QUERIES.len() || f.len() != 1 << (VARS - 2 * QUERIES.len()) {
        return Ok(false);
    }
    let mut ch = Channel::new(&[statement]);
    // all conditions so far: scale and point
    let mut weights = vec![(Fr::ONE, x)];
    let step = |ch: &mut Channel, m: &[Vec<Fr>], claim: &mut Fr, w: &mut Vec<(Fr, Vec<Fr>)>| {
        let mut point = Vec::new();
        for m in m {
            if m.len() != 3 || m[0] + m[1] != *claim {
                return None;
            }
            ch.absorb(m);
            let r = ch.challenge();
            *claim = dots(&self::weights(3, r), m);
            for (k, x) in w.iter_mut() {
                let x = x.remove(0);
                *k *= x * r + (Fr::ONE - x) * (Fr::ONE - r);
            }
            point.push(r);
        }
        (m.len() == 2).then_some(point)
    };
    // points and folded values of the opened fibres
    let folded = |root: &Hash, d: &Domain, r: &[Fr], p: &[usize], o: &[Opening]| {
        let one = |(k, o): (&usize, &Opening)| {
            let good = o.0.len() == 4 && leads(root, d.size() / 4, *k, o);
            if good {
                Some((d.element(*k).pow([4]), twice(&o.0, d, *k, r)?))
            } else {
                None
            }
        };
        if p.len() == o.len() {
            p.iter().zip(o).map(one).collect::<Option<Vec<_>>>()
        } else {
            None
        }
    };
    for (i, (messages, next, y, o)) in rounds.iter().enumerate() {
        let d = place(i)?;
        let Some(r) = step(&mut ch, messages, &mut claim, &mut weights) else {
            return Ok(false);
        };
        ch.absorb(next);
        let n = VARS - 2 * i - 2;
        let mut conditions = vec![(ch.challenge(), *y)];
        ch.absorb(y);
        let p = places(&mut ch, QUERIES[i], d.size() / 4);
        let Some(more) = folded(&root, &d, &r, &p, o) else {
            return Ok(false);
        };
        conditions.extend(more);
        let g = ch.challenge();
        let mut k = Fr::ONE;
        for (x, y) in conditions {
            k *= g;
            weights.push((k, squares(x, n)));
            claim += k * y;
        }
        root = *next;
    }
    let d = place(rounds.len())?;
    let Some(r) = step(&mut ch, &messages, &mut claim, &mut weights) else {
        return Ok(false);
    };
    ch.absorb(&f);
    let p = places(&mut ch, QUERIES[rounds.len()], d.size() / 4);
    let Some(values) = folded(&root, &d, &r, &p, &last) else {
        return Ok(false);
    };
    let sum: Fr = weights
        .iter()
        .map(|(k, x)| *k * dots(&f, &corners(x)))
        .sum();
    let at = |x: Fr| dots(&f, &corners(&squares(x, f.len().ilog2() as usize)));
    Ok(sum == claim && values.iter().all(|(x, y)| at(*x) == *y))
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
