//! Ligero proof of a circuit. The scheme steps follow scipr-lab/libiop commit a2ed2ec2f3e8,
//! libiop/protocols/ligero_iop.tcc and libiop/protocols/encoded/ligero/; the big-number or group arithmetic is the
//! crate named in algo.toml. Parameters: a rank-1 constraint system over the scalar field of BLS12-381 (public inputs,
//! variables, rows of linear combinations), or nothing for x^3 + x + 5 = y; the setup is the same bytes, there is no
//! secret in it. Statement: the public inputs. Witness: the private values. 16 values in a row, 240 opened columns of 4096.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-ligero-v1";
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

/// Vectors that turn all linear conditions into one inner product: the values a, b and c of the rows must be the matrices
/// times z, and the known variables must have their values. With the powers of `r` as weights: weights of a, b and c,
/// weights of z (to be taken away), and what must come out.
fn combine(c: &Circuit, x: &[Fr], r: Fr) -> ([Vec<Fr>; 3], Vec<Fr>, Fr) {
    let m = c.2.len();
    let p: Vec<Fr> = core::iter::successors(Some(Fr::ONE), |p| Some(*p * r))
        .take(3 * m + x.len() + 1)
        .collect();
    let mut t = vec![Fr::ZERO; c.1 as usize];
    for (j, row) in c.2.iter().enumerate() {
        for (k, l) in [&row.0, &row.1, &row.2].into_iter().enumerate() {
            l.iter()
                .for_each(|(i, v)| t[*i as usize] += p[k * m + j] * v);
        }
    }
    let known = &p[3 * m..];
    t.iter_mut().zip(known).for_each(|(t, p)| *t -= p);
    let sum = known[0] + x.iter().zip(&known[1..]).map(|(x, p)| *x * p).sum::<Fr>();
    ([0, 1, 2].map(|k| p[k * m..(k + 1) * m].to_vec()), t, sum)
}

/// The values of the three sides of all rows.
fn sides(c: &Circuit, z: &[Fr]) -> [Vec<Fr>; 3] {
    let side = |f: fn(&(Lc, Lc, Lc)) -> &Lc| c.2.iter().map(|r| dot(f(r), z)).collect();
    [side(|r| &r.0), side(|r| &r.1), side(|r| &r.2)]
}

fn value(f: &[Fr], x: Fr) -> Fr {
    f.iter().rev().fold(Fr::ZERO, |v, c| v * x + c)
}

fn random(n: usize, rng: &mut dyn EntropySource) -> Result<Vec<Fr>> {
    (0..n).map(|_| draw(rng)).collect()
}

fn mul(a: &[Fr], b: &[Fr]) -> Vec<Fr> {
    use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial};
    let [a, b] = [a, b].map(DensePolynomial::from_coefficients_slice);
    (&a * &b).coeffs
}

fn add(a: &mut Vec<Fr>, b: &[Fr], k: Fr) {
    a.resize(a.len().max(b.len()), Fr::ZERO);
    a.iter_mut().zip(b).for_each(|(a, b)| *a += k * b);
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

/// The polynomial through the values on the subgroup of order `h`, hidden: plus X^h - 1 times random numbers.
fn hidden(v: &[Fr], h: usize, k: usize, rng: &mut dyn EntropySource) -> Result<Vec<Fr>> {
    let mut v = v.to_vec();
    v.resize(h, Fr::ZERO);
    let mut f = domain(h, Fr::ONE)?.ifft(&v);
    f.resize(k, Fr::ZERO);
    for (i, r) in random(k - h, rng)?.into_iter().enumerate() {
        f[i] -= r;
        f[i + h] += r;
    }
    Ok(f)
}

/// Values in a row, opened columns, columns, offset of the columns from the subgroup of the values.
const ROW: usize = 16;
const OPEN: usize = 240;
const COLUMNS: usize = 4096;
const DEGREE: usize = ROW + OPEN;

/// Root; masked combinations of the rows for the code, the linear and the product test; opened columns.
type Proof = (Hash, (Vec<Fr>, Vec<Fr>, Vec<Fr>), Vec<Opening>);

fn offset() -> Fr {
    Fr::from(7u64)
}

/// Weights of the rows for the three tests, the polynomials of the linear conditions, and what they must add up to.
type Tests = ([Vec<Fr>; 2], Vec<Vec<Fr>>, Fr);

/// Rows for z, then for a, b and c.
fn counts(c: &Circuit) -> (usize, usize) {
    ((c.1 as usize).div_ceil(ROW), c.2.len().div_ceil(ROW))
}

fn tests(c: &Circuit, x: &[Fr], ch: &mut Channel) -> Result<Tests> {
    let (n, m) = counts(c);
    let ([ra, rb, rc], t, sum) = combine(c, x, ch.challenge());
    let small = domain(ROW, Fr::ONE)?;
    let mut lines = Vec::new();
    let minus: Vec<Fr> = t.iter().map(|t| -*t).collect();
    for v in [minus, ra, rb, rc] {
        lines.extend(v.chunks(ROW).map(|v| small.ifft(v)));
    }
    let w = [(); 2].map(|()| (0..n + 3 * m).map(|_| ch.challenge()).collect());
    Ok((w, lines, sum))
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

fn draw(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Fr::from_le_bytes_mod_order(&b[..]))
}

fn setup(params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    circuit(params)?;
    let _ = rng;
    Ok(params.to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let c = circuit(setup)?;
    let z = assignment(&c, statement, witness)?;
    let x = public(&c, statement)?;
    let mut rows = Vec::new();
    let [a, b, o] = sides(&c, &z);
    for v in [z.to_vec(), a, b, o] {
        for v in v.chunks(ROW) {
            rows.push(hidden(v, ROW, DEGREE, rng)?);
        }
    }
    let (n, m) = counts(&c);
    // masks: any polynomial, one with the sum zero over the subgroup, one that vanishes on it
    let any = random(DEGREE, rng)?;
    let mut linear = random(DEGREE + ROW, rng)?;
    let sum: Fr = linear.iter().step_by(ROW).sum();
    linear[0] -= sum;
    let q = random(2 * DEGREE - ROW, rng)?;
    let mut product = vec![Fr::ZERO; ROW];
    product.extend_from_slice(&q);
    add(&mut product, &q, -Fr::ONE);
    let d = domain(COLUMNS, offset())?;
    let words: Vec<Vec<Fr>> = rows
        .iter()
        .chain([&any, &linear, &product])
        .map(|f| d.fft(f))
        .collect();
    let columns: Vec<Vec<Fr>> = (0..COLUMNS)
        .map(|i| words.iter().map(|w| w[i]).collect())
        .collect();
    let t = tree(&columns);
    let mut ch = Channel::new(&[setup, statement]);
    ch.absorb(&root(&t));
    let ([w, v], lines, _) = tests(&c, &x, &mut ch)?;
    let mut answers = (any, linear, product);
    for ((f, w), l) in rows.iter().zip(&w).zip(&lines) {
        add(&mut answers.0, f, *w);
        add(&mut answers.1, &mul(f, l), Fr::ONE);
    }
    for (j, v) in v.iter().enumerate().take(m) {
        add(&mut answers.2, &mul(&rows[n + j], &rows[n + m + j]), *v);
        add(&mut answers.2, &rows[n + 2 * m + j], -*v);
    }
    ch.absorb(&answers);
    let reveal = |i: usize| (columns[i].clone(), path(&t, i));
    let opened = (0..OPEN).map(|_| reveal(ch.index(COLUMNS))).collect();
    let proof: Proof = (root(&t), answers, opened);
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let c = circuit(setup)?;
    let x = public(&c, statement)?;
    let (root, answers, opened): Proof = all(proof)?;
    let (n, m) = counts(&c);
    let rows = n + 3 * m;
    let mut ch = Channel::new(&[setup, statement]);
    ch.absorb(&root);
    let ([w, v], lines, sum) = tests(&c, &x, &mut ch)?;
    ch.absorb(&answers);
    let (any, linear, product) = answers;
    if [any.len(), linear.len(), product.len(), opened.len()]
        != [DEGREE, DEGREE + ROW, 2 * DEGREE, OPEN]
    {
        return Ok(false);
    }
    let total: Fr = linear.iter().step_by(ROW).sum();
    if total * Fr::from(ROW as u64) != sum
        || divide(product.clone(), ROW)
            .1
            .iter()
            .any(|v| *v != Fr::ZERO)
    {
        return Ok(false);
    }
    let d = domain(COLUMNS, offset())?;
    for o in &opened {
        let i = ch.index(COLUMNS);
        let (at, u) = (d.element(i), &o.0);
        if u.len() != rows + 3 || !leads(&root, COLUMNS, i, o) {
            return Ok(false);
        }
        let mut s = [u[rows], u[rows + 1], u[rows + 2]];
        for ((u, w), l) in u.iter().zip(&w).zip(&lines) {
            s[0] += *w * u;
            s[1] += *u * value(l, at);
        }
        for (j, v) in v.iter().enumerate().take(m) {
            s[2] += *v * (u[n + j] * u[n + m + j] - u[n + 2 * m + j]);
        }
        if s != [value(&any, at), value(&linear, at), value(&product, at)] {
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

    #[test]
    fn default_circuit() {
        // 3^3 + 3 + 5 = 35
        let [st, w] = [&[35][..], &[3, 9, 27]]
            .map(|v| enc(&v.iter().map(|x| Fr::from(*x as u64)).collect::<Vec<_>>()));
        let mut proof = prove(&[], &st, &w, &mut Stream(4)).unwrap();
        assert!(verify(&[], &st, &proof).unwrap());
        for i in (0..proof.len()).step_by(proof.len() / 40) {
            proof[i] ^= 1;
            assert!(!verify(&[], &st, &proof).unwrap_or(false), "byte {i}");
            proof[i] ^= 1;
        }
        let bad = enc(&[3u64, 9, 28].map(Fr::from).to_vec());
        assert!(prove(&[], &st, &bad, &mut Stream(4)).is_err());
    }
}
