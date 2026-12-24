//! UltraPlonk proof of a circuit with custom gates and a lookup table. The scheme steps follow
//! EspressoSystems/jellyfish commit 33d24682025a, plonk/src/proof_system/prover.rs and verifier.rs (UltraPlonk), with
//! the values of all polynomials in the proof in place of the linearisation; the big-number or group arithmetic is the
//! crate named in algo.toml. Parameters: a circuit (public inputs, variables, gates with selectors and wires, lookup
//! table), or nothing for a small one. The setup is for this circuit, its trapdoor is dropped; whoever knows it can
//! forge. Statement: the public inputs. Witness: the private variables.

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

const LABEL: &[u8] = b"nextssl-zk-ultraplonk-v1";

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

fn powers(n: usize, rng: &mut dyn EntropySource) -> Result<Srs> {
    let t = draw(rng)?;
    let mut p = P1::generator();
    let mut o = Vec::new();
    for _ in 0..n {
        o.push(p);
        p *= t;
    }
    Ok((o, P2::generator() * t))
}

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

/// Wires and selectors of a gate, parts of the quotient, smallest number of rows.
const WIRES: usize = 5;
const SELECTORS: usize = 14;
const CHUNKS: usize = 6;
const LEAST: usize = 8;

/// Selectors and the variables on the wires.
type Gate = (Vec<Fr>, Vec<u32>);
/// Public inputs (the first variables), number of variables, gates, table: rows of three values, first a row of zeros.
type Circuit = (u32, u32, Vec<Gate>, Vec<(Fr, Fr, Fr)>);

/// The gate: zero when it holds.
fn gate(q: &[Fr], w: &[Fr]) -> Fr {
    let linear: Fr = q[..4].iter().zip(w).map(|(q, w)| *q * w).sum();
    let fifth: Fr = q[6..10].iter().zip(w).map(|(q, w)| *q * w.pow([5])).sum();
    let products =
        q[4] * w[0] * w[1] + q[5] * w[2] * w[3] + q[10] * w[0] * w[1] * w[2] * w[3] * w[4];
    linear + products + fifth + q[11] - q[12] * w[4]
}

/// The circuit of the parameters; without parameters a xor b = c for numbers of two bits with public c.
fn circuit(params: &[u8]) -> Result<Circuit> {
    if params.is_empty() {
        let mut q = vec![Fr::ZERO; SELECTORS];
        q[13] = Fr::ONE;
        let row = |i: u64| {
            (
                Fr::from(i / 4),
                Fr::from(i % 4),
                Fr::from((i / 4) ^ (i % 4)),
            )
        };
        return Ok((
            1,
            3,
            vec![(q, vec![1, 2, 0, 0, 0])],
            (0..16).map(row).collect(),
        ));
    }
    let c: Circuit = all(params)?;
    let fits =
        |g: &Gate| g.0.len() == SELECTORS && g.1.len() == WIRES && g.1.iter().all(|w| *w < c.1);
    let sizes = c.0 <= c.1 && (1..=1 << 16).contains(&c.1) && c.2.len() <= 1 << 16;
    if !sizes || !c.2.iter().all(fits) || c.3.first() != Some(&(Fr::ZERO, Fr::ZERO, Fr::ZERO)) {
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
    lookup: Vec<Vec<Fr>>,
}

/// Marks the columns: the cosets of the subgroup must not meet.
fn coset(i: usize) -> Fr {
    Fr::from(7u64).pow([i as u64])
}

fn table(c: &Circuit) -> Result<Table> {
    let public = c.0 as usize;
    let rows = (public + c.2.len() + 1)
        .max(c.3.len())
        .max(LEAST)
        .next_power_of_two();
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
    let d = domain(rows, Fr::ONE)?;
    let mut sigma = vec![vec![Fr::ZERO; rows]; WIRES];
    let mut last: Vec<Option<(usize, usize)>> = vec![None; c.1 as usize];
    let mut first = last.clone();
    let name = |(j, i): (usize, usize)| coset(j) * d.element(i);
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
    // the table, filled up with its last row
    let full: Vec<(Fr, Fr, Fr)> = (0..rows).map(|i| c.3[i.min(c.3.len() - 1)]).collect();
    let lookup = vec![
        full.iter().map(|r| r.0).collect(),
        full.iter().map(|r| r.1).collect(),
        full.iter().map(|r| r.2).collect(),
    ];
    Ok(Table {
        rows,
        wires,
        selectors,
        sigma,
        lookup,
    })
}

/// Powers of the secret point, commitments to the columns (permutation, selectors, table), the circuit.
type Setup = (Srs, Vec<P1>, Circuit);

fn load(setup: &[u8]) -> Result<(Setup, Table)> {
    let s: Setup = all(setup)?;
    let t = table(&circuit(&enc(&s.2))?)?;
    if s.0 .0.len() != t.rows + 4 || s.1.len() != WIRES + SELECTORS + 3 {
        return Err(Error::InvalidInput("bad setup"));
    }
    Ok((s, t))
}

/// The challenges eta (table columns), beta and gamma (permutation), delta and epsilon (table), alpha.
struct Challenges {
    beta: Fr,
    gamma: Fr,
    alpha: Fr,
    eta: Fr,
    delta: Fr,
    epsilon: Fr,
}

/// All conditions at a point: `now` holds wires, permutation, selectors, z, table, both halves of the sorted list, y; `next` holds
/// z and the last four at the next row. `ends` are the Lagrange polynomials of the first and the last row.
fn identity(
    now: &[Fr],
    next: &[Fr],
    public: Fr,
    x: Fr,
    ends: [Fr; 2],
    c: &Challenges,
    last: Fr,
) -> Fr {
    let (w, rest) = now.split_at(WIRES);
    let (s, rest) = rest.split_at(WIRES);
    let (q, z) = rest.split_at(SELECTORS);
    let (mut a, mut b) = (z[0], next[0]);
    for (j, (w, s)) in w.iter().zip(s).enumerate() {
        a *= *w + c.beta * coset(j) * x + c.gamma;
        b *= *w + c.beta * s + c.gamma;
    }
    let f = q[SELECTORS - 1] * (w[0] + c.eta * (w[1] + c.eta * w[2]));
    let (one, both) = (Fr::ONE + c.delta, c.epsilon * (Fr::ONE + c.delta));
    let up = z[4] * one * (c.epsilon + f) * (both + z[1] + c.delta * next[1]);
    let down = next[4] * (both + z[2] + c.delta * next[2]) * (both + z[3] + c.delta * next[3]);
    let more = [
        (x - last) * (up - down),
        ends[0] * (z[4] - Fr::ONE),
        ends[1] * (z[4] - Fr::ONE),
        ends[1] * (z[2] - next[3]),
    ];
    let first = [gate(q, w) + public, a - b, ends[0] * (z[0] - Fr::ONE)];
    first
        .iter()
        .chain(&more)
        .rev()
        .fold(Fr::ZERO, |s, v| s * c.alpha + v)
}

/// The part of the public inputs at `x`, and the Lagrange polynomials of the first and the last row.
fn known(rows: usize, inputs: &[Fr], x: Fr) -> Result<(Fr, [Fr; 2])> {
    let l = domain(rows, Fr::ONE)?.evaluate_all_lagrange_coefficients(x);
    Ok((
        -inputs.iter().zip(&l).map(|(x, l)| *x * l).sum::<Fr>(),
        [l[0], l[rows - 1]],
    ))
}

fn inputs(c: &Circuit, statement: &[u8]) -> Result<Vec<Fr>> {
    let x: Vec<Fr> = all(statement)?;
    if x.len() != c.0 as usize {
        return Err(Error::InvalidInput("wrong number of public inputs"));
    }
    Ok(x)
}

/// Commitments of the rounds (wires; sorted list; z and y; quotient), values at the point and at the next row, witnesses.
type Proof = (
    (Vec<P1>, Vec<P1>, Vec<P1>),
    Vec<P1>,
    (Vec<Fr>, Vec<Fr>),
    (P1, P1),
);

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
    let srs = powers(t.rows + 4, rng)?;
    let d = domain(t.rows, Fr::ONE)?;
    let columns = t.sigma.iter().chain(&t.selectors).chain(&t.lookup);
    let coms: Vec<P1> = columns.map(|v| commit(&srs, &d.ifft(v))).collect();
    let s: Setup = (srs, coms, c);
    Ok(enc(&s).to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let ((srs, coms, c), t) = load(setup)?;
    let x = inputs(&c, statement)?;
    let n = t.rows;
    let mut v = Zeroizing::new(x.clone());
    v.extend(all::<Vec<Fr>>(witness)?);
    if v.len() != c.1 as usize {
        return Err(Error::InvalidInput("wrong number of private values"));
    }
    let w: Zeroizing<Vec<Vec<Fr>>> = Zeroizing::new(
        t.wires
            .iter()
            .map(|c| c.iter().map(|i| v[*i as usize]).collect())
            .collect(),
    );
    let line = |c: &[Vec<Fr>], i: usize| c.iter().map(|c| c[i]).collect::<Vec<_>>();
    let holds = |i: usize| {
        gate(&line(&t.selectors, i), &line(&w, i)) == x.get(i).copied().unwrap_or(Fr::ZERO)
    };
    if !(0..n).all(holds) {
        return Err(Error::InvalidInput(
            "the witness does not satisfy the circuit",
        ));
    }
    let d = domain(n, Fr::ONE)?;
    let hide = |v: &[Fr], rng: &mut dyn EntropySource| hidden(v, rng);
    let mut ch = Channel::new(&[&enc(&(coms, c.clone())), statement]);
    let mut f = Vec::new();
    for w in w.iter() {
        f.push(hide(w, rng)?);
    }
    let first: Vec<P1> = f.iter().map(|f| commit(&srs, f)).collect();
    ch.absorb(&first);
    let eta = ch.challenge();
    let join = |a: &[Vec<Fr>], i: usize| a[0][i] + eta * (a[1][i] + eta * a[2][i]);
    let looked: Vec<Fr> = (0..n)
        .map(|i| t.selectors[SELECTORS - 1][i] * join(&w, i))
        .collect();
    let rows: Vec<Fr> = (0..n).map(|i| join(&t.lookup, i)).collect();
    // the looked up values and the table in the order of the table
    let mut left = looked[..n - 1].to_vec();
    let mut sorted = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        sorted.push(*r);
        if !rows[i + 1..].contains(r) {
            let before = left.len();
            left.retain(|v| v != r);
            sorted.extend(vec![*r; before - left.len()]);
        }
    }
    if !left.is_empty() || looked[n - 1] != Fr::ZERO {
        return Err(Error::InvalidInput(
            "the witness does not satisfy the circuit",
        ));
    }
    let halves = [sorted[..n].to_vec(), sorted[n - 1..].to_vec()];
    let h = [hide(&halves[0], rng)?, hide(&halves[1], rng)?];
    let middle: Vec<P1> = h.iter().map(|f| commit(&srs, f)).collect();
    ch.absorb(&middle);
    let mut c = Challenges {
        beta: ch.challenge(),
        gamma: ch.challenge(),
        alpha: Fr::ZERO,
        eta,
        delta: ch.challenge(),
        epsilon: ch.challenge(),
    };
    let mut z = vec![Fr::ONE];
    for i in 0..n - 1 {
        let (mut a, mut b) = (z[i], Fr::ONE);
        for (j, (w, s)) in w.iter().zip(&t.sigma).enumerate() {
            a *= w[i] + c.beta * coset(j) * d.element(i) + c.gamma;
            b *= w[i] + c.beta * s[i] + c.gamma;
        }
        z.push(a * b.inverse().ok_or(Error::Backend("bad challenge"))?);
    }
    let both = c.epsilon * (Fr::ONE + c.delta);
    let mut y = vec![Fr::ONE];
    for i in 0..n - 1 {
        let pair = |v: &[Fr]| both + v[i] + c.delta * v[i + 1];
        let b = pair(&halves[0]) * pair(&halves[1]);
        let a = y[i] * (Fr::ONE + c.delta) * (c.epsilon + looked[i]) * pair(&rows);
        y.push(a * b.inverse().ok_or(Error::Backend("bad challenge"))?);
    }
    f.extend(t.sigma.iter().chain(&t.selectors).map(|v| d.ifft(v)));
    let z = hide(&z, rng)?;
    let y = hide(&y, rng)?;
    let second = vec![commit(&srs, &z), commit(&srs, &y)];
    let [h1, h2] = h;
    f.extend([z, d.ifft(&rows), h1, h2, y]);
    ch.absorb(&second);
    c.alpha = ch.challenge();
    // the quotient from its values on a coset
    let big = domain(8 * n, Fr::from(7u64).pow([99]))?;
    let values: Vec<Vec<Fr>> = f.iter().map(|f| big.fft(f)).collect();
    let after = values.len() - 5;
    let mut quotient = Vec::new();
    for i in 0..8 * n {
        let x0 = big.element(i);
        let (public, ends) = known(n, &x, x0)?;
        let now = line(&values, i);
        let next = line(&values[after..], (i + 8) % (8 * n));
        let zero = (x0.pow([n as u64]) - Fr::ONE)
            .inverse()
            .ok_or(Error::Backend("zero in the domain"))?;
        quotient.push(identity(&now, &next, public, x0, ends, &c, d.element(n - 1)) * zero);
    }
    let mut quotient = big.ifft(&quotient);
    let part = n + 3;
    if quotient.iter().skip(CHUNKS * part).any(|c| *c != Fr::ZERO) {
        return Err(Error::Backend("the quotient is not a polynomial"));
    }
    quotient.resize(CHUNKS * part, Fr::ZERO);
    let mut parts: Vec<Vec<Fr>> = quotient.chunks(part).map(<[Fr]>::to_vec).collect();
    for i in 1..CHUNKS {
        let r = draw(rng)?;
        parts[i - 1].push(r);
        parts[i][0] -= r;
    }
    let third: Vec<P1> = parts.iter().map(|f| commit(&srs, f)).collect();
    ch.absorb(&third);
    let at = ch.challenge();
    let next = at * d.element(1);
    let now: Vec<Fr> = f.iter().map(|f| value(f, at)).collect();
    let then: Vec<Fr> = f[after..].iter().map(|f| value(f, next)).collect();
    let values = (now, then);
    ch.absorb(&values);
    let v = ch.challenge();
    let mut whole = Vec::new();
    parts.iter().rev().for_each(|p| {
        whole.iter_mut().for_each(|c| *c *= at.pow([part as u64]));
        add(&mut whole, p, Fr::ONE);
    });
    let mut now: Vec<&Vec<Fr>> = f.iter().collect();
    now.push(&whole);
    let then: Vec<&Vec<Fr>> = f[after..].iter().collect();
    let ends = (
        self::witness(&srs, &now, at, v),
        self::witness(&srs, &then, next, v),
    );
    let proof: Proof = ((first, middle, second), third, values, ends);
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let ((srs, coms, circuit), t) = load(setup)?;
    let x = inputs(&circuit, statement)?;
    let ((first, middle, second), third, values, ends): Proof = all(proof)?;
    let counts = [
        first.len(),
        second.len(),
        third.len(),
        values.0.len(),
        values.1.len(),
    ];
    if counts != [WIRES, 2, CHUNKS, 2 * WIRES + SELECTORS + 5, 5] || middle.len() != 2 {
        return Ok(false);
    }
    let n = t.rows;
    let mut ch = Channel::new(&[&enc(&(coms.clone(), circuit)), statement]);
    ch.absorb(&first);
    let eta = ch.challenge();
    ch.absorb(&middle);
    let mut c = Challenges {
        beta: ch.challenge(),
        gamma: ch.challenge(),
        alpha: Fr::ZERO,
        eta,
        delta: ch.challenge(),
        epsilon: ch.challenge(),
    };
    ch.absorb(&second);
    c.alpha = ch.challenge();
    ch.absorb(&third);
    let at = ch.challenge();
    ch.absorb(&values);
    let v = ch.challenge();
    ch.absorb(&ends);
    let u = ch.challenge();
    let d = domain(n, Fr::ONE)?;
    let (public, l) = known(n, &x, at)?;
    let Some(zero) = (at.pow([n as u64]) - Fr::ONE).inverse() else {
        return Ok(false);
    };
    let mut now = values.0;
    now.push(identity(&now, &values.1, public, at, l, &c, d.element(n - 1)) * zero);
    let whole = third
        .iter()
        .rev()
        .fold(P1::default(), |s, c| s * at.pow([n as u64 + 3]) + c);
    let columns = coms[WIRES + SELECTORS]
        + (coms[WIRES + SELECTORS + 1] + coms[WIRES + SELECTORS + 2] * eta) * eta;
    let then = [second[0], columns, middle[0], middle[1], second[1]];
    let mut all = first;
    all.extend(&coms[..WIRES + SELECTORS]);
    all.extend(&then);
    all.push(whole);
    let groups = [
        (&all[..], &now[..], at, ends.0),
        (&then[..], &values.1[..], at * d.element(1), ends.1),
    ];
    Ok(opens(&srs, groups, v, u))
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
