//! plookup proof that committed values are in a table. The scheme steps follow kevaundray/plookup commit d848e1c61d2e,
//! src/multiset/ and src/lookup/; the big-number or group arithmetic is the crate named in algo.toml. Parameters: the
//! table, or nothing for the squares of 0 to 7. The trapdoor of the setup is dropped; whoever knows it can forge.
//! Statement: KZG commitment to the polynomial with the values on the subgroup and zero in the last place. Witness: the
//! values, one less than the table has. The proof is not zero-knowledge.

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

const LABEL: &[u8] = b"nextssl-zk-plookup-v1";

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

/// Powers of the secret point, commitment to the table, values of the table.
type Setup = (Srs, P1, Vec<Fr>);

/// The table of the parameters (a power of two, 4 to 65536 values); without parameters the squares of 0, ..., 7.
fn table(params: &[u8]) -> Result<Vec<Fr>> {
    if params.is_empty() {
        return Ok((0..8u64).map(|i| Fr::from(i * i)).collect());
    }
    let t: Vec<Fr> = all(params)?;
    if !(4..=1 << 16).contains(&t.len()) || !t.len().is_power_of_two() {
        return Err(Error::InvalidInput(
            "the size of the table must be a power of two",
        ));
    }
    Ok(t)
}

fn load(setup: &[u8]) -> Result<Setup> {
    let s: Setup = all(setup)?;
    if !s.2.len().is_power_of_two() || s.0 .0.len() != 4 * s.2.len() {
        return Err(Error::InvalidInput("bad setup"));
    }
    Ok(s)
}

/// Values, values at the next row, point.
type Rule<'a> = &'a dyn Fn(&[Fr], &[Fr], Fr) -> Fr;

/// The quotient of the condition by X^n - 1. The condition takes the values of the polynomials, those of the polynomials
/// from `after` on at the next row, and the point.
fn quotient(n: usize, f: &[&Vec<Fr>], after: usize, rule: Rule) -> Result<Vec<Fr>> {
    let big = domain(4 * n, Fr::from(7u64))?;
    let values: Vec<Vec<Fr>> = f.iter().map(|f| big.fft(f)).collect();
    let mut o = Vec::new();
    for i in 0..4 * n {
        let x = big.element(i);
        let now: Vec<Fr> = values.iter().map(|v| v[i]).collect();
        let next: Vec<Fr> = values[after..]
            .iter()
            .map(|v| v[(i + 4) % (4 * n)])
            .collect();
        let zero = (x.pow([n as u64]) - Fr::ONE)
            .inverse()
            .ok_or(Error::Backend("zero in the domain"))?;
        o.push(rule(&now, &next, x) * zero);
    }
    Ok(big.ifft(&o))
}

/// The challenges beta and gamma of the paper, alpha for the combination.
type Challenges = (Fr, Fr, Fr);
/// Commitments to both halves of the sorted list, to the product, to the quotient; values at the point (values, table,
/// halves, product) and at the next row (the last four); witnesses.
type Proof = ((P1, P1), P1, P1, (Vec<Fr>, Vec<Fr>), (P1, P1));

fn identity(now: &[Fr], next: &[Fr], x: Fr, n: usize, (b, g, a): Challenges) -> Fr {
    let w = <Fr as ark_ff::FftField>::get_root_of_unity(n as u64).unwrap_or(Fr::ONE);
    let last = w.pow([n as u64 - 1]);
    let zero = x.pow([n as u64]) - Fr::ONE;
    let end = |at: Fr| {
        zero * at
            * (Fr::from(n as u64) * (x - at))
                .inverse()
                .unwrap_or(Fr::ZERO)
    };
    let both = g * (Fr::ONE + b);
    let up = now[4] * (Fr::ONE + b) * (g + now[0]) * (both + now[1] + b * next[0]);
    let down = next[3] * (both + now[2] + b * next[1]) * (both + now[3] + b * next[2]);
    let parts = [
        (x - last) * (up - down),
        end(Fr::ONE) * (now[4] - Fr::ONE),
        end(last) * (now[4] - Fr::ONE),
        end(last) * (now[2] - next[2]),
    ];
    parts.iter().rev().fold(Fr::ZERO, |s, v| s * a + v)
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
    let t = table(params)?;
    let srs = powers(4 * t.len(), rng)?;
    let com = commit(&srs, &domain(t.len(), Fr::ONE)?.ifft(&t));
    let s: Setup = (srs, com, t);
    Ok(enc(&s).to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let (srs, com, t) = load(setup)?;
    let _ = rng;
    let want: P1 = all(statement)?;
    let n = t.len();
    let mut f: Zeroizing<Vec<Fr>> = Zeroizing::new(all(witness)?);
    if f.len() != n - 1 {
        return Err(Error::InvalidInput("one value less than the table has"));
    }
    f.push(Fr::ZERO);
    let d = domain(n, Fr::ONE)?;
    let first = d.ifft(&f);
    if commit(&srs, &first) != want {
        return Err(Error::InvalidInput(
            "the witness does not open the commitment",
        ));
    }
    let mut left = f[..n - 1].to_vec();
    let mut sorted = Vec::new();
    for (i, r) in t.iter().enumerate() {
        sorted.push(*r);
        if !t[i + 1..].contains(r) {
            let before = left.len();
            left.retain(|v| v != r);
            sorted.extend(vec![*r; before - left.len()]);
        }
    }
    if !left.is_empty() {
        return Err(Error::InvalidInput("a value is not in the table"));
    }
    let halves = [&sorted[..n], &sorted[n - 1..]];
    let [h1, h2] = halves.map(|h| d.ifft(h));
    let mut ch = Channel::new(&[setup, statement]);
    let coms = (commit(&srs, &h1), commit(&srs, &h2));
    ch.absorb(&coms);
    let (b, g) = (ch.challenge(), ch.challenge());
    let mut z = vec![Fr::ONE];
    for i in 0..n - 1 {
        let pair = |v: &[Fr]| g * (Fr::ONE + b) + v[i] + b * v[i + 1];
        let down = pair(halves[0]) * pair(halves[1]);
        let up = z[i] * (Fr::ONE + b) * (g + f[i]) * pair(&t);
        z.push(up * down.inverse().ok_or(Error::Backend("bad challenge"))?);
    }
    let z = d.ifft(&z);
    let second = commit(&srs, &z);
    ch.absorb(&second);
    let c = (b, g, ch.challenge());
    let columns = d.ifft(&t);
    debug_assert_eq!(com, commit(&srs, &columns));
    let mut all = vec![&first, &columns, &h1, &h2, &z];
    let q = quotient(n, &all, 1, &|now, next, x| identity(now, next, x, n, c))?;
    let third = commit(&srs, &q);
    ch.absorb(&third);
    let at = ch.challenge();
    let next = at * d.element(1);
    let values: (Vec<Fr>, Vec<Fr>) = (
        all.iter().map(|f| value(f, at)).collect(),
        all[1..].iter().map(|f| value(f, next)).collect(),
    );
    ch.absorb(&values);
    let v = ch.challenge();
    let then = self::witness(&srs, &all[1..], next, v);
    all.push(&q);
    let proof: Proof = (
        coms,
        second,
        third,
        values,
        (self::witness(&srs, &all, at, v), then),
    );
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let (srs, com, t) = load(setup)?;
    let want: P1 = all(statement)?;
    let (coms, second, third, (now, next), ends): Proof = all(proof)?;
    if now.len() != 5 || next.len() != 4 {
        return Ok(false);
    }
    let n = t.len();
    let mut ch = Channel::new(&[setup, statement]);
    ch.absorb(&coms);
    let (b, g) = (ch.challenge(), ch.challenge());
    ch.absorb(&second);
    let c = (b, g, ch.challenge());
    ch.absorb(&third);
    let at = ch.challenge();
    ch.absorb(&(now.clone(), next.clone()));
    let v = ch.challenge();
    ch.absorb(&ends);
    let u = ch.challenge();
    let Some(zero) = (at.pow([n as u64]) - Fr::ONE).inverse() else {
        return Ok(false);
    };
    let all = [want, com, coms.0, coms.1, second, third];
    let mut now = now;
    now.push(identity(&now, &next, at, n, c) * zero);
    let step = domain(n, Fr::ONE)?.element(1);
    let groups = [
        (&all[..], &now[..], at, ends.0),
        (&all[1..5], &next[..], at * step, ends.1),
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
