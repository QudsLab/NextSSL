//! Virgo proof for a layered arithmetic circuit with private inputs, without trusted setup. The scheme steps follow
//! sunblaze-ucb/Virgo commit 89ecb755bafe, src/linear_gkr/ and src/VPD/ (opening through a univariate sumcheck and
//! FRI), without the masking polynomials; the verifier evaluates the weights itself instead of through a second GKR
//! proof, over the scalar field of BLS12-381; the big-number or group arithmetic is the crate named in algo.toml.
//! Parameters: number of inputs and layers of addition and multiplication gates from the outputs down, or nothing for a
//! small circuit. Statement: the outputs. Witness: the inputs. The proof is not zero-knowledge: the messages of the
//! sumchecks and the opening are in the clear. 128 queries at rate 1/4.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-virgo-v1";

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

/// All layers of the folding: values and tree, and the constant at the end.
type Layers = (Vec<(Vec<Fr>, Tree)>, Fr);

/// The value of the folded function: f(x) = a, f(-x) = b.
fn fold(a: Fr, b: Fr, x: Fr, r: Fr) -> Option<Fr> {
    Some((a + b + r * (a - b) * x.inverse()?) * Fr::from(2u64).inverse()?)
}

/// Folds the values until only a constant is left; the degree is below their number divided by `RATE`.
fn fri_fold(
    ch: &mut Channel,
    mut v: Vec<Fr>,
    offset: Fr,
    hook: &mut dyn FnMut(&mut Channel) -> Fr,
) -> Result<Layers> {
    let mut layers = Vec::new();
    let mut offset = offset;
    while v.len() > RATE {
        let (half, d) = (v.len() / 2, domain(v.len(), offset)?);
        let t = tree(
            &(0..half)
                .map(|i| vec![v[i], v[i + half]])
                .collect::<Vec<_>>(),
        );
        ch.absorb(&root(&t));
        let r = hook(ch);
        let next = (0..half).map(|i| {
            fold(v[i], v[i + half], d.element(i), r).ok_or(Error::Backend("zero in the domain"))
        });
        let next = next.collect::<Result<Vec<_>>>()?;
        layers.push((v, t));
        v = next;
        offset *= offset;
    }
    ch.absorb(&v[0]);
    Ok((layers, v[0]))
}

/// The two values of every layer that lead from place `i` to the constant.
fn fri_open(layers: &Layers, i: usize) -> Vec<Opening> {
    let reveal = |(v, t): &(Vec<Fr>, Tree)| {
        let half = v.len() / 2;
        (vec![v[i % half], v[i % half + half]], path(t, i % half))
    };
    layers.0.iter().map(reveal).collect()
}

/// Checks one query of `n` values with roots, challenges and constant; gives the two values of the first layer.
fn fri_check(
    q: &[Opening],
    i: usize,
    n: usize,
    offset: Fr,
    fri: (&[Hash], &[Fr], Fr),
) -> Result<Option<[Fr; 2]>> {
    let (mut n, mut offset, mut want) = (n, offset, None);
    if q.len() != fri.0.len() {
        return Ok(None);
    }
    for ((o, root), r) in q.iter().zip(fri.0).zip(fri.1) {
        let half = n / 2;
        let at = i % half;
        if o.0.len() != 2
            || !leads(root, half, at, o)
            || want.is_some_and(|w| w != o.0[i % n / half])
        {
            return Ok(None);
        }
        want = fold(o.0[0], o.0[1], domain(n, offset)?.element(at), *r);
        n = half;
        offset *= offset;
    }
    Ok((want == Some(fri.2)).then(|| [q[0].0[0], q[0].0[1]]))
}
fn value(f: &[Fr], x: Fr) -> Fr {
    f.iter().rev().fold(Fr::ZERO, |v, c| v * x + c)
}

fn mul(a: &[Fr], b: &[Fr]) -> Vec<Fr> {
    use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial};
    let [a, b] = [a, b].map(DensePolynomial::from_coefficients_slice);
    (&a * &b).coeffs
}

/// Quotient and remainder of the division by X^n - 1.
fn divide(mut f: Vec<Fr>, n: usize) -> (Vec<Fr>, Vec<Fr>) {
    f.resize(f.len().max(n), Fr::ZERO);
    let mut o = vec![Fr::ZERO; f.len() - n];
    for i in (n..f.len()).rev() {
        o[i - n] = f[i];
        let v = f[i];
        f[i - n] += v;
    }
    f.truncate(n);
    (o, f)
}

/// Gates from the output down: every gate is (multiplication?, left, right) with places in the layer below.
type Gates = Vec<Vec<(u32, u32, u32)>>;
/// Number of inputs, layers.
type Net = (u32, Gates);

/// The circuit of the parameters; without parameters (a b + c d) (a b c d) and a b + c d + a b c d.
fn net(params: &[u8]) -> Result<Net> {
    if params.is_empty() {
        let low = vec![(1, 0, 1), (1, 2, 3)];
        return Ok((
            4,
            vec![vec![(1, 0, 1), (0, 0, 1)], vec![(0, 0, 1), (1, 0, 1)], low],
        ));
    }
    let n: Net = all(params)?;
    let size = |n: usize| (2..=1 << 10).contains(&n) && n.is_power_of_two();
    let mut below: Vec<usize> = n.1.iter().skip(1).map(Vec::len).collect();
    below.push(n.0 as usize);
    let fits = |(l, b): (&Vec<(u32, u32, u32)>, &usize)| {
        size(l.len()) && l.iter().all(|g| g.0 < 2 && (g.1.max(g.2) as usize) < *b)
    };
    if n.1.is_empty() || !size(n.0 as usize) || !n.1.iter().zip(&below).all(fits) {
        return Err(Error::InvalidInput("the circuit is not well formed"));
    }
    Ok(n)
}

/// Messages of both halves of the sumcheck of a layer, values of the layer below at the left and at the right point.
type Step = (Vec<Vec<Fr>>, Vec<Vec<Fr>>, (Fr, Fr));

/// What is left to show: the values of the inputs at two points; a challenge to combine both.
struct Rest {
    points: [Vec<Fr>; 2],
    values: (Fr, Fr),
    alpha: Fr,
}

/// The values of all layers, the inputs first.
fn run(net: &Net, x: Vec<Fr>) -> Vec<Vec<Fr>> {
    let mut values = vec![x];
    for l in net.1.iter().rev() {
        let b = &values[values.len() - 1];
        let gate = |g: &(u32, u32, u32)| {
            let (l, r) = (b[g.1 as usize], b[g.2 as usize]);
            if g.0 == 1 {
                l * r
            } else {
                l + r
            }
        };
        let up = l.iter().map(gate).collect();
        values.push(up);
    }
    values
}

/// The layers from the outputs down to the inputs, in linear time: first the sumcheck over the left inputs of the gates,
/// then the one over the right inputs.
fn walk(ch: &mut Channel, net: &Net, values: &[Vec<Fr>]) -> (Vec<Step>, Rest) {
    let point: Vec<Fr> = (0..net.1[0].len().ilog2())
        .map(|_| ch.challenge())
        .collect();
    let mut scale = corners(&point);
    let mut rest = Rest {
        points: [Vec::new(), Vec::new()],
        values: (Fr::ZERO, Fr::ZERO),
        alpha: Fr::ZERO,
    };
    let mut steps = Vec::new();
    for (l, b) in net.1.iter().zip(values.iter().rev().skip(1)) {
        let mut t = [vec![Fr::ZERO; b.len()], vec![Fr::ZERO; b.len()], b.clone()];
        for (g, s) in l.iter().zip(&scale) {
            let (i, v) = (g.1 as usize, *s * b[g.2 as usize]);
            if g.0 == 1 {
                t[0][i] += v;
            } else {
                t[0][i] += s;
                t[1][i] += v;
            }
        }
        let (first, p) = sum_prove(ch, &mut t, 2, &|v| v[0] * v[2] + v[1]);
        let (left, near) = (t[2][0], corners(&p));
        let mut t = [vec![Fr::ZERO; b.len()], vec![Fr::ZERO; b.len()], b.clone()];
        for (g, s) in l.iter().zip(&scale) {
            t[1 - g.0 as usize][g.2 as usize] += *s * near[g.1 as usize];
        }
        let (second, r) = sum_prove(ch, &mut t, 2, &|v| {
            v[0] * left * v[2] + v[1] * (left + v[2])
        });
        let ends = (left, t[2][0]);
        ch.absorb(&ends);
        let alpha = ch.challenge();
        scale = near
            .iter()
            .zip(corners(&r))
            .map(|(p, r)| *p + alpha * r)
            .collect();
        steps.push((first, second, ends));
        rest = Rest {
            points: [p, r],
            values: ends,
            alpha,
        };
    }
    (steps, rest)
}

/// Checks all layers; `n` inputs.
fn follow(ch: &mut Channel, net: &Net, y: &[Fr], steps: &[Step]) -> Option<Rest> {
    if steps.len() != net.1.len() {
        return None;
    }
    let mut scale = corners(
        &(0..y.len().ilog2())
            .map(|_| ch.challenge())
            .collect::<Vec<_>>(),
    );
    let mut claim = dots(&scale, y);
    let mut rest = None;
    for (k, (l, (first, second, ends))) in net.1.iter().zip(steps).enumerate() {
        let bits = net.1.get(k + 1).map_or(net.0 as usize, Vec::len).ilog2() as usize;
        let (value, p) = sum_verify(ch, first, bits, 2, claim)?;
        let (value, r) = sum_verify(ch, second, bits, 2, value)?;
        let (left, right) = (corners(&p), corners(&r));
        let mut w = [Fr::ZERO; 2];
        for (g, s) in l.iter().zip(&scale) {
            w[1 - g.0 as usize] += left[g.1 as usize] * right[g.2 as usize] * s;
        }
        if value != w[0] * ends.0 * ends.1 + w[1] * (ends.0 + ends.1) {
            return None;
        }
        ch.absorb(ends);
        let alpha = ch.challenge();
        claim = ends.0 + alpha * ends.1;
        scale = left
            .iter()
            .zip(&right)
            .map(|(p, r)| *p + alpha * r)
            .collect();
        rest = Some(Rest {
            points: [p, r],
            values: *ends,
            alpha,
        });
    }
    rest
}

fn outputs(net: &Net, statement: &[u8]) -> Result<Vec<Fr>> {
    let y: Vec<Fr> = all(statement)?;
    if y.len() != net.1[0].len() {
        return Err(Error::InvalidInput("wrong number of outputs"));
    }
    Ok(y)
}

/// The values of all layers for private inputs that give the outputs.
fn inputs(net: &Net, statement: &[u8], witness: &[u8]) -> Result<Vec<Vec<Fr>>> {
    let (x, y): (Vec<Fr>, _) = (all(witness)?, outputs(net, statement)?);
    if x.len() != net.0 as usize {
        return Err(Error::InvalidInput("wrong number of inputs"));
    }
    let values = run(net, x);
    if values.last() != Some(&y) {
        return Err(Error::InvalidInput("the witness does not give the outputs"));
    }
    Ok(values)
}
/// Every query halves the chance of a word that is far from all polynomials.
const QUERIES: usize = 128;

/// Roots of the polynomial through the inputs and of the quotient; layers; roots and constant of the low-degree test;
/// openings of both oracles and of the test for every query.
type Proof = ((Hash, Hash), Vec<Step>, (Vec<Hash>, Fr), Vec<Query>);
type Query = (Vec<Opening>, Vec<Opening>);

fn offset() -> Fr {
    Fr::from(7u64)
}

/// Pairs f(x), f(-x) with their tree.
fn pairs(d: &Domain, f: &[Fr]) -> (Vec<Vec<Fr>>, Tree) {
    let v = d.fft(f);
    let half = v.len() / 2;
    let leaves: Vec<Vec<Fr>> = (0..half).map(|i| vec![v[i], v[i + half]]).collect();
    let t = tree(&leaves);
    (leaves, t)
}

/// The weights of the inputs as a polynomial, the sum over the subgroup that must come out, challenges.
struct Tests {
    line: Vec<Fr>,
    sum: Fr,
    w: [Fr; 5],
}

/// The two points as one sum over the subgroup of order `h`.
fn line(rest: &Rest, h: usize) -> Result<(Vec<Fr>, Fr)> {
    let [p, r] = rest.points.each_ref().map(|x| corners(x));
    let w: Vec<Fr> = p.iter().zip(r).map(|(p, r)| *p + rest.alpha * r).collect();
    Ok((
        domain(h, Fr::ONE)?.ifft(&w),
        rest.values.0 + rest.alpha * rest.values.1,
    ))
}

/// The function of the low-degree test at `x` from the values of the polynomial and of the quotient.
fn mixed(f: Fr, q: Fr, x: Fr, t: &Tests, h: usize) -> Option<Fr> {
    let mean = t.sum * Fr::from(h as u64).inverse()?;
    let rest = (f * value(&t.line, x) - (x.pow([h as u64]) - Fr::ONE) * q - mean) * x.inverse()?;
    Some(t.w[0] * f + (t.w[1] + t.w[2] * x) * q + (t.w[3] + t.w[4] * x) * rest)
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
    net(params)?;
    let _ = rng;
    Ok(params.to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let net = net(setup)?;
    let _ = rng;
    let values = Zeroizing::new(inputs(&net, statement, witness)?);
    let h = net.0 as usize;
    let n = RATE * h;
    let d = domain(n, offset())?;
    let f = domain(h, Fr::ONE)?.ifft(&values[0]);
    let mut ch = Channel::new(&[setup, statement]);
    let first = pairs(&d, &f);
    ch.absorb(&root(&first.1));
    let (steps, rest) = walk(&mut ch, &net, &values);
    let (line, sum) = line(&rest, h)?;
    let second = pairs(&d, &divide(mul(&f, &line), h).0);
    ch.absorb(&root(&second.1));
    let t = Tests {
        line,
        sum,
        w: core::array::from_fn(|_| ch.challenge()),
    };
    let at = |i: usize| {
        let (k, half) = (i % (n / 2), i / (n / 2));
        mixed(first.0[k][half], second.0[k][half], d.element(i), &t, h)
            .ok_or(Error::Backend("zero in the domain"))
    };
    let v = (0..n).map(at).collect::<Result<Vec<_>>>()?;
    let layers = fri_fold(&mut ch, v, offset(), &mut Channel::challenge)?;
    let mut queries = Vec::new();
    for _ in 0..QUERIES {
        let i = ch.index(n / 2);
        let reveal = |(l, t): &(Vec<Vec<Fr>>, Tree)| (l[i].clone(), path(t, i));
        queries.push((vec![reveal(&first), reveal(&second)], fri_open(&layers, i)));
    }
    let roots = layers.0.iter().map(|l| root(&l.1)).collect();
    let proof: Proof = (
        (root(&first.1), root(&second.1)),
        steps,
        (roots, layers.1),
        queries,
    );
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let net = net(setup)?;
    let y = outputs(&net, statement)?;
    let h = net.0 as usize;
    let n = RATE * h;
    let (oracles, steps, (roots, last), queries): Proof = all(proof)?;
    if roots.len() != h.ilog2() as usize || queries.len() != QUERIES {
        return Ok(false);
    }
    let mut ch = Channel::new(&[setup, statement]);
    ch.absorb(&oracles.0);
    let Some(rest) = follow(&mut ch, &net, &y, &steps) else {
        return Ok(false);
    };
    let (line, sum) = line(&rest, h)?;
    ch.absorb(&oracles.1);
    let t = Tests {
        line,
        sum,
        w: core::array::from_fn(|_| ch.challenge()),
    };
    let mut challenges = Vec::new();
    for r in &roots {
        ch.absorb(r);
        challenges.push(ch.challenge());
    }
    ch.absorb(&last);
    let d = domain(n, offset())?;
    for (o, q) in &queries {
        let i = ch.index(n / 2);
        if o.len() != 2
            || o.iter()
                .zip([&oracles.0, &oracles.1])
                .any(|(o, r)| o.0.len() != 2 || !leads(r, n / 2, i, o))
        {
            return Ok(false);
        }
        let Some(v) = fri_check(q, i, n, offset(), (&roots, &challenges, last))? else {
            return Ok(false);
        };
        for (k, v) in v.into_iter().enumerate() {
            if mixed(o[0].0[k], o[1].0[k], d.element(i + k * n / 2), &t, h) != Some(v) {
                return Ok(false);
            }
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
