//! HyperPlonk proof of a circuit. The scheme steps follow EspressoSystems/hyperplonk commit 2a3b55c97ad8,
//! hyperplonk/src/snark.rs and subroutines/src/poly_iop/ (zero, product and permutation check), with one opening for
//! every point; the big-number or group arithmetic is the crate named in algo.toml. Parameters: a circuit (public
//! inputs, variables, gates with selectors and wires), or nothing for a small one. The setup is for this circuit, its
//! trapdoor is dropped; whoever knows it can forge. Statement: the public inputs. Witness: the private variables. The
//! proof is not zero-knowledge.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const LABEL: &[u8] = b"nextssl-zk-hyperplonk-v1";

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

/// Sumcheck for the sum of `f` (degree `d`) of the tables: the messages (values at 0, ..., d) and the point. The tables
/// end as their values at the point.
fn sum_prove(
    ch: &mut Channel,
    t: &mut [Vec<Fr>],
    d: usize,
    f: &dyn Fn(&[Fr]) -> Fr,
) -> (Vec<Vec<Fr>>, Vec<Fr>) {
    let (mut messages, mut point) = (Vec::new(), Vec::new());
    while t[0].len() > 1 {
        let mut m = vec![Fr::ZERO; d + 1];
        for i in 0..t[0].len() / 2 {
            let mut v: Vec<Fr> = t.iter().map(|t| t[2 * i]).collect();
            let step: Vec<Fr> = t.iter().map(|t| t[2 * i + 1] - t[2 * i]).collect();
            for m in &mut m {
                *m += f(&v);
                v.iter_mut().zip(&step).for_each(|(v, s)| *v += s);
            }
        }
        ch.absorb(&m);
        let r = ch.challenge();
        t.iter_mut().for_each(|t| bind(t, r));
        messages.push(m);
        point.push(r);
    }
    (messages, point)
}

/// The value the function must have at the point, and the point.
fn sum_verify(
    ch: &mut Channel,
    m: &[Vec<Fr>],
    n: usize,
    d: usize,
    claim: Fr,
) -> Option<(Fr, Vec<Fr>)> {
    let (mut claim, mut point) = (claim, Vec::new());
    if m.len() != n {
        return None;
    }
    for m in m {
        if m.len() != d + 1 || m[0] + m[1] != claim {
            return None;
        }
        ch.absorb(m);
        let r = ch.challenge();
        claim = dots(&weights(d + 1, r), m);
        point.push(r);
    }
    Some((claim, point))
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

/// Wires and selectors of a gate, smallest number of rows.
const WIRES: usize = 3;
const SELECTORS: usize = 5;
const LEAST: usize = 8;

/// Selectors and the variables on the wires.
type Gate = (Vec<Fr>, Vec<u32>);
/// Public inputs (the first variables), number of variables, gates.
type Circuit = (u32, u32, Vec<Gate>);

/// The gate: zero when it holds.
fn gate(q: &[Fr], w: &[Fr]) -> Fr {
    q[0] * w[0] + q[1] * w[1] + q[2] * w[2] + q[3] * w[0] * w[1] + q[4]
}

/// The circuit of the parameters; without parameters x^3 + x + 5 = y with public y.
fn circuit(params: &[u8]) -> Result<Circuit> {
    if params.is_empty() {
        let (one, no) = (Fr::ONE, Fr::ZERO);
        let product = |a, b, o| (vec![no, no, -one, one, no], vec![a, b, o]);
        let last = (vec![one, one, -one, no, Fr::from(5u64)], vec![3, 1, 0]);
        return Ok((1, 4, vec![product(1, 1, 2), product(2, 1, 3), last]));
    }
    let c: Circuit = all(params)?;
    let fits =
        |g: &Gate| g.0.len() == SELECTORS && g.1.len() == WIRES && g.1.iter().all(|w| *w < c.1);
    let sizes = c.0 <= c.1 && (1..=1 << 16).contains(&c.1) && c.2.len() <= 1 << 16;
    if !sizes || !c.2.iter().all(fits) {
        return Err(Error::InvalidInput("the circuit is not well formed"));
    }
    Ok(c)
}

/// The circuit as columns: first a row for every public input, then the gates, then empty rows.
struct Table {
    rows: usize,
    wires: Vec<Vec<u32>>,
    selectors: Vec<Vec<Fr>>,
    sigma: Vec<Vec<Fr>>,
}

fn table(c: &Circuit) -> Result<Table> {
    let public = c.0 as usize;
    let rows = (public + c.2.len() + 1).max(LEAST).next_power_of_two();
    let mut wires = vec![vec![0; rows]; WIRES];
    let mut selectors = vec![vec![Fr::ZERO; rows]; SELECTORS];
    for i in 0..public {
        wires[0][i] = i as u32;
        selectors[0][i] = Fr::ONE;
    }
    for (i, (q, w)) in c.2.iter().enumerate() {
        wires
            .iter_mut()
            .zip(w)
            .for_each(|(c, w)| c[public + i] = *w);
        selectors
            .iter_mut()
            .zip(q)
            .for_each(|(c, q)| c[public + i] = *q);
    }
    // every place points to the next place with the same variable
    let mut sigma = vec![vec![Fr::ZERO; rows]; WIRES];
    let mut last: Vec<Option<(usize, usize)>> = vec![None; c.1 as usize];
    let mut first = last.clone();
    let name = |(j, i): (usize, usize)| Fr::from((j * rows + i) as u64);
    for (j, w) in wires.iter().enumerate() {
        for (i, v) in w.iter().enumerate() {
            let v = *v as usize;
            match last[v] {
                Some((a, b)) => sigma[a][b] = name((j, i)),
                None => first[v] = Some((j, i)),
            }
            last[v] = Some((j, i));
        }
    }
    for (f, l) in first.iter().zip(&last) {
        if let (Some(f), Some(l)) = (f, l) {
            sigma[l.0][l.1] = name(*f);
        }
    }
    Ok(Table {
        rows,
        wires,
        selectors,
        sigma,
    })
}

/// For every i the corners of the last coordinates of the secret point from i on in G1; the coordinates in G2.
type Powers = (Vec<Vec<P1>>, Vec<P2>);
/// Powers, commitments to permutation and selectors, circuit.
type Setup = (Powers, Vec<P1>, Circuit);
/// Commitments to the wires and to the tree of products; sumcheck messages; values of all columns at the point; openings
/// of the columns and of the tree at five points.
type Proof = (
    (Vec<P1>, P1),
    Vec<Vec<Fr>>,
    Vec<Fr>,
    (Vec<P1>, Vec<Vec<P1>>),
);

/// A table of n coordinates belongs to the last n coordinates of the secret point.
fn commit(p: &Powers, f: &[Fr]) -> P1 {
    let n = f.len().ilog2() as usize;
    p.0[p.0.len() - 1 - n]
        .iter()
        .zip(f)
        .map(|(p, f)| *p * f)
        .sum()
}

fn opened(p: &Powers, f: &[Fr], x: &[Fr]) -> Vec<P1> {
    let mut f = f.to_vec();
    let mut o = Vec::new();
    for x in x {
        let step: Vec<Fr> = f.chunks(2).map(|c| c[1] - c[0]).collect();
        o.push(commit(p, &step));
        bind(&mut f, *x);
    }
    o
}

fn opens(p: &Powers, c: P1, x: &[Fr], y: Fr, w: &[P1]) -> bool {
    let g = P2::generator();
    let points = &p.1[p.1.len() - x.len()..];
    let sum: Gt = w
        .iter()
        .zip(points)
        .zip(x)
        .map(|((w, t), x)| e(w, &(*t - g * x)))
        .sum();
    w.len() == x.len() && e(&(c - P1::generator() * y), &g) == sum
}

fn load(setup: &[u8]) -> Result<(Setup, Table)> {
    let s: Setup = all(setup)?;
    let t = table(&circuit(&enc(&s.2))?)?;
    let n = t.rows.ilog2() as usize + 1;
    let right =
        s.0 .0
            .iter()
            .enumerate()
            .all(|(i, v)| i <= n && v.len() == 1 << (n - i));
    if s.0 .0.len() != n + 1 || s.0 .1.len() != n || !right || s.1.len() != WIRES + SELECTORS {
        return Err(Error::InvalidInput("bad setup"));
    }
    Ok((s, t))
}

/// All conditions on a row. `v` holds eq, wires, permutation, selectors, the numbers of the rows, the public inputs, and
/// four views of the tree of products: leaves, inner nodes, left and right children.
fn rules(v: &[Fr], rows: Fr, (b, g, a): (Fr, Fr, Fr)) -> Fr {
    let (w, rest) = v[1..].split_at(WIRES);
    let (s, rest) = rest.split_at(WIRES);
    let (q, rest) = rest.split_at(SELECTORS);
    let (mut up, mut down) = (Fr::ONE, Fr::ONE);
    for (j, (w, s)) in w.iter().zip(s).enumerate() {
        up *= *w + b * (rows * Fr::from(j as u64) + rest[0]) + g;
        down *= *w + b * s + g;
    }
    let product = rest[2] * down - up;
    let node = rest[3] - rest[4] * rest[5];
    v[0] * (gate(q, w) - rest[1] + a * (product + a * node))
}

const DEGREE: usize = WIRES + 2;

/// Where the tree is opened: leaves, inner nodes, left and right children at the point, and the product of everything.
fn views(r: &[Fr]) -> [Vec<Fr>; 5] {
    let (zero, one) = (Fr::ZERO, Fr::ONE);
    let mut top = vec![one; r.len() + 1];
    top[0] = zero;
    [
        [r, &[zero]].concat(),
        [r, &[one]].concat(),
        [&[zero], r].concat(),
        [&[one], r].concat(),
        top,
    ]
}

fn inputs(c: &Circuit, statement: &[u8]) -> Result<Vec<Fr>> {
    let x: Vec<Fr> = all(statement)?;
    if x.len() != c.0 as usize {
        return Err(Error::InvalidInput("wrong number of public inputs"));
    }
    Ok(x)
}

/// The pairing.
fn e(a: &P1, b: &P2) -> Gt {
    Bls12_381::pairing(*a, *b)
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
wire!(P1 P2 Gt Fr u8 u32);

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

fn draw(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Fr::from_le_bytes_mod_order(&b[..]))
}

fn setup(params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let c = circuit(params)?;
    let t = table(&c)?;
    let n = t.rows.ilog2() as usize + 1;
    let point: Vec<Fr> = (0..n).map(|_| draw(rng)).collect::<Result<_>>()?;
    let g = P1::generator();
    let lists = (0..=n)
        .map(|i| corners(&point[i..]).into_iter().map(|k| g * k).collect())
        .collect();
    let p: Powers = (lists, point.iter().map(|k| P2::generator() * k).collect());
    let coms = t
        .sigma
        .iter()
        .chain(&t.selectors)
        .map(|v| commit(&p, v))
        .collect();
    let s: Setup = (p, coms, c);
    Ok(enc(&s).to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let ((p, _, c), t) = load(setup)?;
    let _ = rng;
    let mut x = inputs(&c, statement)?;
    let n = t.rows;
    let mut v = Zeroizing::new(x.clone());
    v.extend(all::<Vec<Fr>>(witness)?);
    if v.len() != c.1 as usize {
        return Err(Error::InvalidInput("wrong number of private values"));
    }
    x.resize(n, Fr::ZERO);
    let w: Vec<Vec<Fr>> = t
        .wires
        .iter()
        .map(|c| c.iter().map(|i| v[*i as usize]).collect())
        .collect();
    let line = |c: &[Vec<Fr>], i: usize| c.iter().map(|c| c[i]).collect::<Vec<_>>();
    if !(0..n).all(|i| gate(&line(&t.selectors, i), &line(&w, i)) == x[i]) {
        return Err(Error::InvalidInput(
            "the witness does not satisfy the circuit",
        ));
    }
    let mut ch = Channel::new(&[setup, statement]);
    let first: Vec<P1> = w.iter().map(|w| commit(&p, w)).collect();
    ch.absorb(&first);
    let (b, g) = (ch.challenge(), ch.challenge());
    let mut products = Vec::new();
    for i in 0..n {
        let (mut up, mut down) = (Fr::ONE, Fr::ONE);
        for (j, (w, s)) in w.iter().zip(&t.sigma).enumerate() {
            up *= w[i] + b * Fr::from((j * n + i) as u64) + g;
            down *= w[i] + b * s[i] + g;
        }
        products.push(up * down.inverse().ok_or(Error::Backend("bad challenge"))?);
    }
    for i in 0..n - 1 {
        products.push(products[2 * i] * products[2 * i + 1]);
    }
    products.push(Fr::ONE);
    let second = commit(&p, &products);
    ch.absorb(&second);
    let a = ch.challenge();
    let z: Vec<Fr> = (0..n.ilog2()).map(|_| ch.challenge()).collect();
    let mut columns = w;
    columns.extend(t.sigma);
    columns.extend(t.selectors);
    let mut tables = vec![corners(&z)];
    tables.extend(columns.clone());
    tables.push((0..n).map(|i| Fr::from(i as u64)).collect());
    tables.push(x);
    tables.push(products[..n].to_vec());
    tables.push(products[n..].to_vec());
    tables.push(products.iter().step_by(2).copied().collect());
    tables.push(products.iter().skip(1).step_by(2).copied().collect());
    let size = Fr::from(n as u64);
    let (messages, r) = sum_prove(&mut ch, &mut tables, DEGREE, &|v| rules(v, size, (b, g, a)));
    let k = columns.len();
    let values: Vec<Fr> = tables[1..=k]
        .iter()
        .chain(&tables[k + 3..])
        .map(|t| t[0])
        .collect();
    ch.absorb(&values);
    let d = ch.challenge();
    let mut whole = vec![Fr::ZERO; n];
    for c in columns.iter().rev() {
        whole.iter_mut().zip(c).for_each(|(w, c)| *w = *w * d + c);
    }
    let ends = (
        opened(&p, &whole, &r),
        views(&r).iter().map(|x| opened(&p, &products, x)).collect(),
    );
    let proof: Proof = ((first, second), messages, values, ends);
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let ((p, coms, c), t) = load(setup)?;
    let x = inputs(&c, statement)?;
    let ((first, second), messages, values, ends): Proof = all(proof)?;
    let k = 2 * WIRES + SELECTORS;
    if first.len() != WIRES || values.len() != k + 4 || ends.1.len() != 5 {
        return Ok(false);
    }
    let mut ch = Channel::new(&[setup, statement]);
    ch.absorb(&first);
    let (b, g) = (ch.challenge(), ch.challenge());
    ch.absorb(&second);
    let a = ch.challenge();
    let bits = t.rows.ilog2() as usize;
    let z: Vec<Fr> = (0..bits).map(|_| ch.challenge()).collect();
    let Some((value, r)) = sum_verify(&mut ch, &messages, bits, DEGREE, Fr::ZERO) else {
        return Ok(false);
    };
    let near = z
        .iter()
        .zip(&r)
        .map(|(a, b)| *a * b + (Fr::ONE - a) * (Fr::ONE - b))
        .product();
    let mut v = vec![near];
    v.extend_from_slice(&values[..k]);
    // the number of a row is linear in its bits
    v.push(r.iter().rev().fold(Fr::ZERO, |s, r| s + s + r));
    v.push(dots(&x, &corners(&r)));
    v.extend_from_slice(&values[k..]);
    if value != rules(&v, Fr::from(t.rows as u64), (b, g, a)) {
        return Ok(false);
    }
    ch.absorb(&values);
    let d = ch.challenge();
    let whole = first
        .iter()
        .chain(&coms)
        .rev()
        .fold(P1::default(), |s, c| s * d + c);
    let value = values[..k].iter().rev().fold(Fr::ZERO, |s, v| s * d + v);
    let mut tree = values[k..].to_vec();
    tree.push(Fr::ONE);
    let views = views(&r);
    let nodes = views
        .iter()
        .zip(&tree)
        .zip(&ends.1)
        .all(|((x, y), w)| opens(&p, second, x, *y, w));
    Ok(nodes && opens(&p, whole, &r, value, &ends.0))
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
