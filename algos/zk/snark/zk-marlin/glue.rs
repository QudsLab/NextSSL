//! Marlin proof of a circuit with a universal setup. The scheme steps follow arkworks-rs/marlin commit 026b73c20638,
//! src/lib.rs and src/ahp/; the big-number or group arithmetic is the crate named in algo.toml. Parameters: a rank-1
//! constraint system over the scalar field of BLS12-381 (public inputs, variables, rows of linear combinations), or
//! nothing for x^3 + x + 5 = y. Statement: the public inputs. Witness: the private values. The setup is for circuits up
//! to a size, with commitments to the entries of the matrices; its trapdoor is dropped, whoever knows it can forge.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const LABEL: &[u8] = b"nextssl-zk-marlin-v1";
/// A linear combination: variables with coefficients. Variable 0 is the constant one, then come the public inputs.
type Lc = Vec<(u32, Fr)>;
/// Public inputs, all variables (with the constant), rows a * b = c.
type Circuit = (u32, u32, Vec<(Lc, Lc, Lc)>);

/// The circuit of the parameters; without parameters x^3 + x + 5 = y with public y and private x, x^2, x^3.
fn circuit(params: &[u8]) -> Result<Circuit> {
    let one = |i: u32| vec![(i, Fr::ONE)];
    if params.is_empty() {
        let last = vec![(4, Fr::ONE), (2, Fr::ONE), (0, Fr::from(5u64))];
        return Ok((
            1,
            5,
            vec![
                (one(2), one(2), one(3)),
                (one(3), one(2), one(4)),
                (last, one(0), one(1)),
            ],
        ));
    }
    let c: Circuit = all(params)?;
    let fits = |l: &Lc| l.iter().all(|(i, _)| *i < c.1);
    let sizes = c.0 < c.1 && c.1 <= 1 << 16 && (1..=1 << 16).contains(&c.2.len());
    if !sizes || !c.2.iter().all(|r| fits(&r.0) && fits(&r.1) && fits(&r.2)) {
        return Err(Error::InvalidInput("the circuit is not well formed"));
    }
    Ok(c)
}

fn dot(l: &Lc, z: &[Fr]) -> Fr {
    l.iter().map(|(i, c)| z[*i as usize] * c).sum()
}

/// The public inputs of a statement.
fn public(c: &Circuit, statement: &[u8]) -> Result<Vec<Fr>> {
    let v: Vec<Fr> = all(statement)?;
    if v.len() != c.0 as usize {
        return Err(Error::InvalidInput("wrong number of public inputs"));
    }
    Ok(v)
}

/// The values of all variables; every row must hold.
fn assignment(c: &Circuit, statement: &[u8], witness: &[u8]) -> Result<Zeroizing<Vec<Fr>>> {
    let mut z = Zeroizing::new(vec![Fr::ONE]);
    z.extend(public(c, statement)?);
    z.extend(all::<Vec<Fr>>(witness)?);
    if z.len() != c.1 as usize
        || !c
            .2
            .iter()
            .all(|(a, b, o)| dot(a, &z) * dot(b, &z) == dot(o, &z))
    {
        return Err(Error::InvalidInput(
            "the witness does not satisfy the circuit",
        ));
    }
    Ok(z)
}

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

type Domain = Radix2EvaluationDomain<Fr>;

/// The powers of the root of order `n`, times `offset`.
fn domain(n: usize, offset: Fr) -> Result<Domain> {
    let d = Domain::new(n).and_then(|d| d.get_coset(offset));
    d.ok_or(Error::InvalidInput("too large"))
}

/// Powers of the secret point in G1, and its image in G2.
type Srs = (Vec<P1>, P2);

fn commit(s: &Srs, f: &[Fr]) -> P1 {
    s.0.iter().zip(f).map(|(p, f)| *p * f).sum()
}

fn value(f: &[Fr], x: Fr) -> Fr {
    f.iter().rev().fold(Fr::ZERO, |v, c| v * x + c)
}

fn add(a: &mut Vec<Fr>, b: &[Fr], k: Fr) {
    a.resize(a.len().max(b.len()), Fr::ZERO);
    a.iter_mut().zip(b).for_each(|(a, b)| *a += k * b);
}

/// The polynomial through the values on the subgroup, hidden: plus X^n - 1 times three random numbers.
fn hidden(v: &[Fr], rng: &mut dyn EntropySource) -> Result<Vec<Fr>> {
    let n = v.len();
    let mut f = domain(n, Fr::ONE)?.ifft(v);
    f.resize(n + 3, Fr::ZERO);
    for i in 0..3 {
        let r = draw(rng)?;
        f[i] -= r;
        f[i + n] += r;
    }
    Ok(f)
}

/// Witness for the values of all polynomials at `x`: the quotient of their combination with the powers of `v`.
fn witness(s: &Srs, f: &[&Vec<Fr>], x: Fr, v: Fr) -> P1 {
    let (mut all, mut k) = (Vec::new(), Fr::ONE);
    for f in f {
        add(&mut all, f, k);
        k *= v;
    }
    let mut r = Fr::ZERO;
    for c in all.iter_mut().rev() {
        (*c, r) = (r, r * x + *c);
    }
    commit(s, &all)
}

/// Opening of several commitments at one point: commitments, values, point, witness.
type Group<'a> = (&'a [P1], &'a [Fr], Fr, P1);

/// Checks both openings with one pairing equation.
fn opens(s: &Srs, groups: [Group; 2], v: Fr, u: Fr) -> bool {
    let (mut left, mut right, mut scale) = (P1::default(), P1::default(), Fr::ONE);
    for (c, y, x, w) in groups {
        let mut k = scale;
        for (c, y) in c.iter().zip(y) {
            right += *c * k - s.0[0] * (*y * k);
            k *= v;
        }
        left += w * scale;
        right += w * (x * scale);
        scale *= u;
    }
    e(&left, &s.1) == e(&right, &P2::generator())
}

/// Row, column and value (times the column, divided by the size of the subgroup) of the entries of a matrix.
type Entries = [Vec<Fr>; 3];

/// Sizes of the subgroups for the variables and rows, for the known variables, for the entries of a matrix.
struct Sizes {
    h: usize,
    x: usize,
    k: usize,
}

fn sizes(c: &Circuit) -> Sizes {
    let x = (c.0 as usize + 1).next_power_of_two();
    let h =
        c.2.len()
            .max(c.1 as usize - c.0 as usize - 1 + x)
            .next_power_of_two()
            .max(2 * x);
    let count = |f: fn(&(Lc, Lc, Lc)) -> &Lc| c.2.iter().map(|r| f(r).len()).sum::<usize>();
    let k = count(|r| &r.0)
        .max(count(|r| &r.1))
        .max(count(|r| &r.2))
        .max(2)
        .next_power_of_two();
    Sizes { h, x, k }
}

/// The place of a variable: the known ones form a subgroup.
fn place(s: &Sizes, known: usize, i: usize) -> usize {
    let step = s.h / s.x;
    if i <= known {
        return i * step;
    }
    let i = i - known - 1;
    // the places in between, then the unused ones are left empty
    i / (step - 1) * step + i % (step - 1) + 1
}

fn entries(c: &Circuit, s: &Sizes) -> Result<Vec<Entries>> {
    let d = domain(s.h, Fr::ONE)?;
    let part = Fr::from(s.h as u64)
        .inverse()
        .ok_or(Error::Backend("zero"))?;
    let mut all = vec![
        [Vec::new(), Vec::new(), Vec::new()],
        [Vec::new(), Vec::new(), Vec::new()],
        Default::default(),
    ];
    for (j, r) in c.2.iter().enumerate() {
        for (m, l) in all.iter_mut().zip([&r.0, &r.1, &r.2]) {
            for (i, v) in l {
                let col = d.element(place(s, c.0 as usize, *i as usize));
                m[0].push(d.element(j));
                m[1].push(col);
                m[2].push(*v * col * part);
            }
        }
    }
    for m in &mut all {
        m[0].resize(s.k, Fr::ONE);
        m[1].resize(s.k, Fr::ONE);
        m[2].resize(s.k, Fr::ZERO);
    }
    Ok(all)
}

/// Powers of the secret point; the shifts for both degree bounds in G2; commitments to the entries; the circuit.
type Setup = (Srs, (P2, P2), Vec<P1>, Circuit);

fn load(setup: &[u8]) -> Result<(Setup, Sizes)> {
    let s: Setup = all(setup)?;
    let n = sizes(&circuit(&enc(&s.3))?);
    if s.0 .0.len() != most(&n) || s.2.len() != 9 {
        return Err(Error::InvalidInput("bad setup"));
    }
    Ok((s, n))
}

/// Coefficients that the commitments need.
fn most(s: &Sizes) -> usize {
    (3 * s.h + 6).max(6 * s.k)
}

/// The quotient and the remainder by X^n - 1.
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

fn mul(a: &[Fr], b: &[Fr]) -> Vec<Fr> {
    use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial};
    let [a, b] = [a, b].map(DensePolynomial::from_coefficients_slice);
    (&a * &b).coeffs
}

fn vanish(n: usize, x: Fr) -> Fr {
    x.pow([n as u64]) - Fr::ONE
}

/// Moves a polynomial up so that its degree is only possible below `bound`.
fn shifted(srs: &Srs, f: &[Fr], bound: usize) -> P1 {
    srs.0[srs.0.len() - bound..]
        .iter()
        .zip(f)
        .map(|(p, f)| *p * f)
        .sum()
}

/// Numerator and denominator of the sum over the entries at a point; `v` holds the nine index values.
fn fraction(v: &[Fr], eta: &[Fr], alpha: Fr, beta: Fr) -> (Fr, Fr) {
    let below = |m: usize| (alpha - v[3 * m]) * (beta - v[3 * m + 1]);
    let (a, b, c) = (below(0), below(1), below(2));
    (
        eta[0] * v[2] * b * c + eta[1] * v[5] * a * c + eta[2] * v[8] * a * b,
        a * b * c,
    )
}

/// Commitments (private part, a, b, mask; t, g, its shift, h; g, its shift, h), values at both points, witnesses.
type Proof = ((Vec<P1>, Vec<P1>, Vec<P1>), (Vec<Fr>, Vec<Fr>), (P1, P1));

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
    let n = sizes(&c);
    let t = draw(rng)?;
    let mut p = P1::generator();
    let mut points = Vec::new();
    for _ in 0..most(&n) {
        points.push(p);
        p *= t;
    }
    let up = |bound: usize| P2::generator() * t.pow([(most(&n) - bound) as u64]);
    let shifts = (up(n.h - 1), up(n.k - 1));
    let srs = (points, P2::generator() * t);
    let d = domain(n.k, Fr::ONE)?;
    let coms = entries(&c, &n)?
        .iter()
        .flatten()
        .map(|v| commit(&srs, &d.ifft(v)))
        .collect();
    let s: Setup = (srs, shifts, coms, c);
    Ok(enc(&s).to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let ((srs, _, _, c), n) = load(setup)?;
    let z = assignment(&c, statement, witness)?;
    let known = c.0 as usize;
    let mut ch = Channel::new(&[setup, statement]);
    let d = domain(n.h, Fr::ONE)?;
    let mut places = Zeroizing::new(vec![Fr::ZERO; n.h]);
    for (i, z) in z.iter().enumerate() {
        places[place(&n, known, i)] = *z;
    }
    let small = domain(n.x, Fr::ONE)?;
    let open = small.ifft(
        &places
            .iter()
            .step_by(n.h / n.x)
            .copied()
            .collect::<Vec<_>>(),
    );
    // z = private part * (X^x - 1) + known part; at the known places the private part may be anything
    let rest = |i: usize| {
        let x = d.element(i);
        (places[i] - value(&open, x)) * vanish(n.x, x).inverse().unwrap_or(Fr::ZERO)
    };
    let private = hidden(&(0..n.h).map(rest).collect::<Vec<_>>(), rng)?;
    let side = |f: fn(&(Lc, Lc, Lc)) -> &Lc, rng: &mut dyn EntropySource| {
        let mut v: Vec<Fr> = c.2.iter().map(|r| dot(f(r), &z)).collect();
        v.resize(n.h, Fr::ZERO);
        hidden(&v, rng)
    };
    let (a, b) = (side(|r| &r.0, rng)?, side(|r| &r.1, rng)?);
    let mut mask = (0..3 * n.h + 5)
        .map(|_| draw(rng))
        .collect::<Result<Vec<_>>>()?;
    let sum: Fr = mask.iter().step_by(n.h).sum();
    mask[0] -= sum;
    let first: Vec<P1> = [&private, &a, &b, &mask].map(|f| commit(&srs, f)).to_vec();
    ch.absorb(&first);
    let alpha = ch.challenge();
    let eta = [ch.challenge(), ch.challenge(), ch.challenge()];
    let bad = || Error::Backend("bad challenge");
    let scale = vanish(n.h, alpha);
    let kernel = d
        .elements()
        .map(|x| Some(scale * (alpha - x).inverse()?))
        .collect::<Option<Vec<_>>>();
    let kernel = kernel.ok_or_else(bad)?;
    let mut t = vec![Fr::ZERO; n.h];
    for (r, k) in c.2.iter().zip(&kernel) {
        for (l, eta) in [&r.0, &r.1, &r.2].into_iter().zip(&eta) {
            l.iter()
                .for_each(|(i, v)| t[place(&n, known, *i as usize)] += *eta * v * k);
        }
    }
    let t = d.ifft(&t);
    let mut sides = mul(&a, &b);
    sides.iter_mut().for_each(|v| *v *= eta[2]);
    add(&mut sides, &a, eta[0]);
    add(&mut sides, &b, eta[1]);
    let mut whole = vec![Fr::ZERO; n.x];
    whole.extend_from_slice(&private);
    add(&mut whole, &private, -Fr::ONE);
    add(&mut whole, &open, Fr::ONE);
    let mut q = mask.clone();
    add(&mut q, &mul(&d.ifft(&kernel), &sides), Fr::ONE);
    add(&mut q, &mul(&t, &whole), -Fr::ONE);
    let (h1, mut g1) = divide(q, n.h);
    g1.remove(0);
    let second = vec![
        commit(&srs, &t),
        commit(&srs, &g1),
        shifted(&srs, &g1, n.h - 1),
        commit(&srs, &h1),
    ];
    ch.absorb(&second);
    let beta = ch.challenge();
    let scale = scale * vanish(n.h, beta);
    let small = domain(n.k, Fr::ONE)?;
    let index = entries(&c, &n)?.concat();
    let row = |i: usize| {
        let (a, b) = fraction(
            &index.iter().map(|v| v[i]).collect::<Vec<_>>(),
            &eta,
            alpha,
            beta,
        );
        Some(scale * a * b.inverse()?)
    };
    let f = small.ifft(
        &(0..n.k)
            .map(row)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(bad)?,
    );
    let index: Vec<Vec<Fr>> = index.iter().map(|v| small.ifft(v)).collect();
    let big = domain(8 * n.k, Fr::from(7u64))?;
    let (values, right) = (
        index.iter().map(|f| big.fft(f)).collect::<Vec<_>>(),
        big.fft(&f),
    );
    let row = |i: usize| {
        let (a, b) = fraction(
            &values.iter().map(|v| v[i]).collect::<Vec<_>>(),
            &eta,
            alpha,
            beta,
        );
        Some((scale * a - b * right[i]) * vanish(n.k, big.element(i)).inverse()?)
    };
    let mut h2 = big.ifft(
        &(0..8 * n.k)
            .map(row)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(bad)?,
    );
    h2.truncate(6 * n.k);
    let g2 = f[1..].to_vec();
    let third = vec![
        commit(&srs, &g2),
        shifted(&srs, &g2, n.k - 1),
        commit(&srs, &h2),
    ];
    ch.absorb(&third);
    let gamma = ch.challenge();
    let one = [&private, &a, &b, &mask, &t, &g1, &h1];
    let two: Vec<&Vec<Fr>> = index.iter().chain([&g2, &h2]).collect();
    let values: (Vec<Fr>, Vec<Fr>) = (
        one.iter().map(|f| value(f, beta)).collect(),
        two.iter().map(|f| value(f, gamma)).collect(),
    );
    ch.absorb(&values);
    let v = ch.challenge();
    let ends = (
        self::witness(&srs, &one, beta, v),
        self::witness(&srs, &two, gamma, v),
    );
    let proof: Proof = ((first, second, third), values, ends);
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let ((srs, shifts, index, c), n) = load(setup)?;
    let x = public(&c, statement)?;
    let ((first, second, third), (one, two), ends): Proof = all(proof)?;
    if [first.len(), second.len(), third.len(), one.len(), two.len()] != [4, 4, 3, 7, 11] {
        return Ok(false);
    }
    let mut ch = Channel::new(&[setup, statement]);
    ch.absorb(&first);
    let alpha = ch.challenge();
    let eta = [ch.challenge(), ch.challenge(), ch.challenge()];
    ch.absorb(&second);
    let beta = ch.challenge();
    ch.absorb(&third);
    let gamma = ch.challenge();
    ch.absorb(&(one.clone(), two.clone()));
    let v = ch.challenge();
    ch.absorb(&ends);
    let u = ch.challenge();
    let mut known = vec![Fr::ONE];
    known.extend(x);
    known.resize(n.x, Fr::ZERO);
    let z = one[0] * vanish(n.x, beta) + value(&domain(n.x, Fr::ONE)?.ifft(&known), beta);
    let Some(kernel) = (alpha - beta)
        .inverse()
        .map(|i| (vanish(n.h, alpha) - vanish(n.h, beta)) * i)
    else {
        return Ok(false);
    };
    let sides = eta[0] * one[1] + eta[1] * one[2] + eta[2] * one[1] * one[2];
    let outer = one[3] + kernel * sides - one[4] * z == one[6] * vanish(n.h, beta) + beta * one[5];
    let (a, b) = fraction(&two, &eta, alpha, beta);
    let mean = one[4] * Fr::from(n.k as u64).inverse().unwrap_or(Fr::ZERO);
    let left = vanish(n.h, alpha) * vanish(n.h, beta) * a - b * (gamma * two[9] + mean);
    let inner = left == two[10] * vanish(n.k, gamma);
    let bound = |f: &P1, up: &P1, shift: &P2| e(up, &P2::generator()) == e(f, shift);
    let bounds = bound(&second[1], &second[2], &shifts.0) && bound(&third[0], &third[1], &shifts.1);
    let at = [&first[..], &second[..2], &second[3..]].concat();
    let then = [&index[..], &third[..1], &third[2..]].concat();
    let groups = [
        (&at[..], &one[..], beta, ends.0),
        (&then[..], &two[..], gamma, ends.1),
    ];
    Ok(outer && inner && bounds && opens(&srs, groups, v, u))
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
