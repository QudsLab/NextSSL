//! ProtoGalaxy folding of many instances of a circuit. The scheme steps follow privacy-scaling-explorations/sonobe
//! commit 7f042351e73d, folding-schemes/src/folding/protogalaxy/folding.rs, over BLS12-381, three instances at a time;
//! the folded instance is opened, the recursion over a cycle of curves is left out; the big-number or group arithmetic
//! is the crate named in algo.toml. Parameters: a rank-1 constraint system over the scalar field of BLS12-381 (public
//! inputs, variables, rows of linear combinations), or nothing for x^3 + x + 5 = y; the setup is the same bytes, there
//! is no secret in it. Statement: a list with the public inputs of every instance. Witness: a list with the private
//! values of every instance. The proof is short but not zero-knowledge.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::PairingOutput,
    short_weierstrass::Projective,
};
use ark_ff::{field_hashers::DefaultFieldHasher, AdditiveGroup, Field, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha256, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const LABEL: &[u8] = b"nextssl-zk-protogalaxy-v1";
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

/// Independent points: one for each value, one for the blinding.
struct Key(Vec<P1>, P1);

impl Key {
    fn new(n: usize) -> Result<Self> {
        let g = (0..n as u32).map(|i| hash1(&[b"g", &i.to_be_bytes()]));
        Ok(Self(g.collect::<Result<_>>()?, hash1(&[b"h"])?))
    }
    fn commit(&self, v: &[Fr], blind: Fr) -> P1 {
        self.0.iter().zip(v).map(|(g, v)| *g * v).sum::<P1>() + self.1 * blind
    }
}

fn row(u: Fr, x: &[Fr], w: &[Fr]) -> Zeroizing<Vec<Fr>> {
    Zeroizing::new([&[u], x, w].concat())
}

/// Private values and rows of the circuit.
fn sizes(c: &Circuit) -> (usize, usize) {
    ((c.1 - c.0 - 1) as usize, c.2.len())
}

/// a + r b
fn mix(a: &[Fr], b: &[Fr], r: Fr) -> Vec<Fr> {
    a.iter().zip(b).map(|(a, b)| *a + r * b).collect()
}

type Domain = Radix2EvaluationDomain<Fr>;

/// The powers of the root of order `n`, times `offset`.
fn domain(n: usize, offset: Fr) -> Result<Domain> {
    let d = Domain::new(n).and_then(|d| d.get_coset(offset));
    d.ok_or(Error::InvalidInput("too large"))
}

type Lists = Vec<Vec<Fr>>;

fn publics(c: &Circuit, statement: &[u8]) -> Result<Lists> {
    let v: Lists = all(statement)?;
    if v.is_empty() || v.len() > 1 << 16 || v.iter().any(|x| x.len() != c.0 as usize) {
        return Err(Error::InvalidInput("wrong number of public inputs"));
    }
    Ok(v)
}

/// The private values of all instances, which must fit the circuit.
fn privates(c: &Circuit, x: &Lists, witness: &[u8]) -> Result<Zeroizing<Lists>> {
    let w: Zeroizing<Lists> = Zeroizing::new(all(witness)?);
    let good = |(x, w): (&Vec<Fr>, &Vec<Fr>)| {
        let z = row(Fr::ONE, x, w);
        z.len() == c.1 as usize
            && c.2
                .iter()
                .all(|(a, b, o)| dot(a, &z) * dot(b, &z) == dot(o, &z))
    };
    if w.len() != x.len() || !x.iter().zip(w.iter()).all(good) {
        return Err(Error::InvalidInput(
            "the witness does not satisfy the circuit",
        ));
    }
    Ok(w)
}

/// Instances folded in one step, together with the running one.
const STEP: usize = 3;

/// The running instance: commitment, public inputs, the numbers whose products weigh the rows, the weighted sum.
struct Running {
    w: P1,
    x: Vec<Fr>,
    b: Vec<Fr>,
    e: Fr,
}

/// Coefficients of F without the constant one, coefficients of K.
type Step = (Vec<Fr>, Vec<Fr>);
/// Commitments of all instances, steps, private values of the folded instance.
type Proof = (Vec<P1>, Vec<Step>, Vec<Fr>);

fn value(f: &[Fr], x: Fr) -> Fr {
    f.iter().rev().fold(Fr::ZERO, |v, c| v * x + c)
}

/// The weight of row i is the product of the b[k] for the bits k of i.
fn weigh(c: &Circuit, z: &[Fr], b: &[Fr]) -> Fr {
    let weight = |i: usize| {
        (0..b.len())
            .filter(|k| i >> k & 1 == 1)
            .map(|k| b[k])
            .product::<Fr>()
    };
    let row =
        |(i, r): (usize, &(Lc, Lc, Lc))| weight(i) * (dot(&r.0, z) * dot(&r.1, z) - dot(&r.2, z));
    c.2.iter().enumerate().map(row).sum()
}

/// Values at `r` of the Lagrange polynomials of the subgroup of order 4, and of X^4 - 1.
fn four(r: Fr) -> Result<(Vec<Fr>, Fr)> {
    let d = domain(STEP + 1, Fr::ONE)?;
    Ok((
        d.evaluate_all_lagrange_coefficients(r),
        d.evaluate_vanishing_polynomial(r),
    ))
}

/// The instances of a step: the running one, then the new ones, the last of them more than once if there are too few.
fn chosen<'a, T>(run: &'a T, new: &'a [T]) -> Vec<&'a T> {
    let mut v = vec![run];
    v.extend((0..STEP).map(|i| &new[i.min(new.len() - 1)]));
    v
}

fn blend(v: &[&Vec<Fr>], l: &[Fr]) -> Vec<Fr> {
    (0..v[0].len())
        .map(|i| v.iter().zip(l).map(|(v, l)| v[i] * l).sum())
        .collect()
}

fn begin(c: &Circuit, w: P1, x: &[Fr], ch: &mut Channel) -> Running {
    let bits = c.2.len().next_power_of_two().ilog2() as usize;
    Running {
        w,
        x: x.to_vec(),
        b: (0..bits).map(|_| ch.challenge()).collect(),
        e: Fr::ZERO,
    }
}

/// delta, delta^2, delta^4, ...
fn squares(ch: &mut Channel, n: usize) -> Vec<Fr> {
    core::iter::successors(Some(ch.challenge()), |d| Some(d.square()))
        .take(n)
        .collect()
}

impl Running {
    /// The step after F: gives F(alpha) and moves the weights.
    fn turn(&mut self, f: &[Fr], delta: &[Fr], ch: &mut Channel) -> Fr {
        ch.absorb(&f.to_vec());
        let alpha = ch.challenge();
        self.b = mix(&self.b, delta, alpha);
        self.e + alpha * value(f, alpha)
    }
    /// The step after K: gives the weights of the instances.
    fn end(
        &mut self,
        x: &[Vec<Fr>],
        w: &[P1],
        k: &[Fr],
        f: Fr,
        ch: &mut Channel,
    ) -> Result<Vec<Fr>> {
        ch.absorb(&k.to_vec());
        let gamma = ch.challenge();
        let (l, zero) = four(gamma)?;
        self.e = f * l[0] + zero * value(k, gamma);
        self.x = blend(&chosen(&self.x, x), &l);
        self.w = chosen(&self.w, w)
            .into_iter()
            .zip(&l)
            .map(|(w, l)| *w * l)
            .sum();
        Ok(l)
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

/// RFC 9380 hash to G1 (BLS12381G1_XMD:SHA-256_SSWU_RO_) with `LABEL` as the tag.
fn hash1(parts: &[&[u8]]) -> Result<P1> {
    let bad = |_| Error::Backend("hash to curve");
    MapToCurveBasedHasher::<P1, DefaultFieldHasher<Sha256, 128>, WBMap<g1::Config>>::new(LABEL)
        .and_then(|h| h.hash(&join(parts)))
        .map(Into::into)
        .map_err(bad)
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
    let x = publics(&c, statement)?;
    let k = Key::new(sizes(&c).0.max(sizes(&c).1))?;
    let mut ch = Channel::new(&[setup, statement]);
    let w = privates(&c, &x, witness)?;
    let _ = rng;
    let coms: Vec<P1> = w.iter().map(|w| k.commit(w, Fr::ZERO)).collect();
    ch.absorb(&coms);
    let mut run = begin(&c, coms[0], &x[0], &mut ch);
    let mut wide = Zeroizing::new(w[0].clone());
    let mut steps: Vec<Step> = Vec::new();
    for ((x, w), coms) in x[1..]
        .chunks(STEP)
        .zip(w[1..].chunks(STEP))
        .zip(coms[1..].chunks(STEP))
    {
        let n = run.b.len();
        let delta = squares(&mut ch, n);
        // F and K from their values
        let d = domain(n + 1, Fr::ONE)?;
        let z = row(Fr::ONE, &run.x, &wide);
        let mut f = d.ifft(
            &d.elements()
                .map(|r| weigh(&c, &z, &mix(&run.b, &delta, r)))
                .collect::<Vec<_>>(),
        );
        f.truncate(n + 1);
        f.remove(0);
        let now = run.turn(&f, &delta, &mut ch);
        let d = domain(8, Fr::from(7u64))?;
        let mut v = Vec::new();
        for r in d.elements() {
            let (l, zero) = four(r)?;
            let z = row(
                Fr::ONE,
                &blend(&chosen(&run.x, x), &l),
                &blend(&chosen(&*wide, w), &l),
            );
            let zero = zero.inverse().ok_or(Error::Backend("zero in the domain"))?;
            v.push((weigh(&c, &z, &run.b) - now * l[0]) * zero);
        }
        let mut q = d.ifft(&v);
        q.truncate(3);
        let l = run.end(x, coms, &q, now, &mut ch)?;
        *wide = blend(&chosen(&*wide, w), &l);
        steps.push((f, q));
    }
    let proof: Proof = (coms, steps, wide.to_vec());
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let c = circuit(setup)?;
    let x = publics(&c, statement)?;
    let k = Key::new(sizes(&c).0.max(sizes(&c).1))?;
    let mut ch = Channel::new(&[setup, statement]);
    let (coms, steps, wide): Proof = all(proof)?;
    if coms.len() != x.len()
        || steps.len() != (x.len() - 1).div_ceil(STEP)
        || wide.len() != sizes(&c).0
    {
        return Ok(false);
    }
    ch.absorb(&coms);
    let mut run = begin(&c, coms[0], &x[0], &mut ch);
    for ((x, w), (f, q)) in x[1..].chunks(STEP).zip(coms[1..].chunks(STEP)).zip(&steps) {
        let delta = squares(&mut ch, run.b.len());
        if f.len() != delta.len() || q.len() != 3 {
            return Ok(false);
        }
        let now = run.turn(f, &delta, &mut ch);
        run.end(x, w, q, now, &mut ch)?;
    }
    Ok(k.commit(&wide, Fr::ZERO) == run.w
        && weigh(&c, &row(Fr::ONE, &run.x, &wide), &run.b) == run.e)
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
