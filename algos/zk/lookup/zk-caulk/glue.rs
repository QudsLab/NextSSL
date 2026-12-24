//! Caulk proof that a hidden value is at a hidden place of a committed table. The scheme steps follow
//! caulk-crypto/caulk commit 8210b51fb8a9, src/single/mod.rs, src/single/unity.rs and src/pedersen.rs; the big-number
//! or group arithmetic is the crate named in algo.toml. Parameters: logarithm of the size of the table (4 bytes, little
//! endian, 1 to 16), or nothing for 3. Statement: KZG commitment to the polynomial with the table on the subgroup,
//! commitment v G + r H to the value. Witness: table, place (4 bytes) and r. The trapdoor of the setup is dropped;
//! whoever knows it can forge.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{field_hashers::DefaultFieldHasher, AdditiveGroup, Field, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha256, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const LABEL: &[u8] = b"nextssl-zk-caulk-v1";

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

type Domain = Radix2EvaluationDomain<Fr>;

/// The powers of the root of order `n`, times `offset`.
fn domain(n: usize, offset: Fr) -> Result<Domain> {
    let d = Domain::new(n).and_then(|d| d.get_coset(offset));
    d.ok_or(Error::InvalidInput("too large"))
}

/// Powers of the secret point x in G1; x and x^2 in G2; logarithm of the size of the table.
type Setup = (Vec<P1>, (P2, P2), u32);
/// The factor a (x - w^i) in G2 with its two partners; proof for the commitment to the value; proof for the factor.
type Proof = ((P2, P1, P2), (P1, Fr, Fr), Unity);
/// Commitments to f and to the quotient, values of f, witnesses.
type Unity = ((P1, P1), (Fr, Fr), (P1, P1));

/// Size of the subgroup for the proof about the factor.
fn small(log: u32) -> usize {
    (log as usize + 6).next_power_of_two()
}

/// Largest power in the setup.
fn most(log: u32) -> usize {
    (1 << log).max(2 * small(log) + 4)
}

fn load(setup: &[u8]) -> Result<Setup> {
    let s: Setup = all(setup)?;
    if !(1..=16).contains(&s.2) || s.0.len() != most(s.2) + 1 {
        return Err(Error::InvalidInput("bad setup"));
    }
    Ok(s)
}

fn commit(s: &Setup, f: &[Fr]) -> P1 {
    s.0.iter().zip(f).map(|(p, f)| *p * f).sum()
}

/// The generator that hides the value.
fn blind() -> Result<P1> {
    hash1(&[b"blinding"])
}

/// The quotient by X - x; the remainder is dropped.
fn over(f: &[Fr], x: Fr) -> Vec<Fr> {
    let (mut o, mut r) = (f.to_vec(), Fr::ZERO);
    for c in o.iter_mut().rev() {
        (*c, r) = (r, r * x + *c);
    }
    o
}

/// The conditions at the point `x` are k f(x) + c - l (a x - b), with f at x / w and x / w^2: gives k, c and l. The values
/// of f on the subgroup are a - b, a w - b, a, b, then a / b, squared again and again until it is 1.
fn conditions(log: u32, x: Fr, one: Fr, two: Fr) -> Result<(Fr, Fr, Fr)> {
    let n = small(log);
    let d = domain(n, Fr::ONE)?;
    let zero = x.pow([n as u64]) - Fr::ONE;
    let part = Fr::from(n as u64).inverse().ok_or(Error::Backend("zero"))?;
    let end = log as usize + 5;
    let at = |i: usize| Some(zero * d.element(i) * part * (x - d.element(i)).inverse()?);
    let bad = || Error::Backend("bad challenge");
    let l = [0, 1, 2, 3, 4, end]
        .into_iter()
        .map(at)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(bad)?;
    let rest: Fr = (0..n)
        .filter(|i| *i < 5 || *i == end || *i == end + 1)
        .map(|i| x - d.element(i))
        .product();
    let w = d.element(1);
    let k = l[0] + l[1] + (Fr::ONE - w) * l[2] + l[3] + one * l[4] + rest;
    let c = (one - two) * l[2] + (two - w * one) * l[3] - two * l[4] + (one - Fr::ONE) * l[5]
        - one * one * rest;
    Ok((k, c, l[0] + l[1]))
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

/// RFC 9380 hash to G1 (BLS12381G1_XMD:SHA-256_SSWU_RO_) with `LABEL` as the tag.
fn hash1(parts: &[&[u8]]) -> Result<P1> {
    let bad = |_| Error::Backend("hash to curve");
    MapToCurveBasedHasher::<P1, DefaultFieldHasher<Sha256, 128>, WBMap<g1::Config>>::new(LABEL)
        .and_then(|h| h.hash(&join(parts)))
        .map(Into::into)
        .map_err(bad)
}

fn setup(params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let log = match params.first_chunk::<4>() {
        _ if params.is_empty() => 3,
        Some(b) if params.len() == 4 => u32::from_le_bytes(*b),
        _ => {
            return Err(Error::InvalidInput(
                "the parameter is one number of 4 bytes",
            ))
        }
    };
    if !(1..=16).contains(&log) {
        return Err(Error::InvalidInput(
            "the table must have 2^1 to 2^16 values",
        ));
    }
    let x = draw(rng)?;
    let mut p = P1::generator();
    let mut points = Vec::new();
    for _ in 0..=most(log) {
        points.push(p);
        p *= x;
    }
    let s: Setup = (
        points,
        (P2::generator() * x, P2::generator() * x.square()),
        log,
    );
    Ok(enc(&s).to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let set = load(setup)?;
    let log = set.2;
    let want: (P1, P1) = all(statement)?;
    let (t, i, r): (Vec<Fr>, u32, Fr) = all(witness)?;
    let t = Zeroizing::new(t);
    if t.len() != 1 << log || i as usize >= t.len() {
        return Err(Error::InvalidInput(
            "wrong size of the table, or a place outside of it",
        ));
    }
    let (g, bg) = (P1::generator(), blind()?);
    let (table, value) = (domain(t.len(), Fr::ONE)?, t[i as usize]);
    let f = table.ifft(&t);
    if (commit(&set, &f), g * value + bg * r) != want {
        return Err(Error::InvalidInput(
            "the witness does not open the commitments",
        ));
    }
    let mut ch = Channel::new(&[setup, statement]);
    let (a, s, w) = (draw(rng)?, draw(rng)?, table.element(i as usize));
    let b = a * w;
    let bad = || Error::Backend("bad random number");
    let z = set.1 .0 * a - P2::generator() * b;
    let ours = commit(&set, &over(&f, w)) * a.inverse().ok_or_else(bad)? + bg * s;
    let first = (z, ours, -(P2::generator() * r) - z * s);
    ch.absorb(&first);
    let (s1, s2) = (draw(rng)?, draw(rng)?);
    let mask = g * s1 + bg * s2;
    ch.absorb(&mask);
    let c = ch.challenge();
    let second = (mask, s1 + c * value, s2 + c * r);
    ch.absorb(&(second.1, second.2));
    // the factor has degree one, and b / a is a root of unity
    let n = small(log);
    let d = domain(n, Fr::ONE)?;
    let mut v = vec![
        a - b,
        a * d.element(1) - b,
        a,
        b,
        a * b.inverse().ok_or_else(bad)?,
    ];
    for i in 4..log as usize + 4 {
        v.push(v[i].square());
    }
    v.push(draw(rng)?);
    v.resize(n, Fr::ZERO);
    let f = hidden(&v, rng)?;
    let big = domain(4 * n, Fr::from(7u64))?;
    let back = [d.element(n - 1), d.element(n - 2)];
    let row = |i: usize| {
        let x = big.element(i);
        let (k, c, l) = conditions(
            log,
            x,
            self::value(&f, x * back[0]),
            self::value(&f, x * back[1]),
        )?;
        let zero = (x.pow([n as u64]) - Fr::ONE).inverse().ok_or_else(bad)?;
        Ok((k * self::value(&f, x) + c - l * (a * x - b)) * zero)
    };
    let h = big.ifft(&(0..4 * n).map(row).collect::<Result<Vec<_>>>()?);
    let top = &set.0[most(log) - 1..];
    let coms = (commit(&set, &f), commit(&set, &h) - top[1] * a + top[0] * b);
    ch.absorb(&coms);
    let x = ch.challenge();
    let [x1, x2] = back.map(|w| x * w);
    let values = (self::value(&f, x1), self::value(&f, x2));
    let (k, c, l) = conditions(log, x, values.0, values.1)?;
    let mut p = vec![c + l * b, -l * a];
    add(&mut p, &f, k);
    add(&mut p, &h, Fr::ONE - x.pow([n as u64]));
    let ends = (
        commit(&set, &over(&over(&f, x1), x2)),
        commit(&set, &over(&p, x)),
    );
    let proof: Proof = (first, second, (coms, values, ends));
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let set = load(setup)?;
    let log = set.2;
    let (table, com): (P1, P1) = all(statement)?;
    let (first, second, (coms, values, ends)): Proof = all(proof)?;
    let (g, bg, two) = (P1::generator(), blind()?, P2::generator());
    let (z, ours, partner) = first;
    if z == P2::default() {
        return Ok(false);
    }
    let mut ch = Channel::new(&[setup, statement]);
    ch.absorb(&first);
    ch.absorb(&second.0);
    let c = ch.challenge();
    ch.absorb(&(second.1, second.2));
    ch.absorb(&coms);
    let x = ch.challenge();
    let opening = second.0 + com * c == g * second.1 + bg * second.2;
    let place = e(&ours, &z) + e(&bg, &partner) == e(&(table - com), &two);
    let d = domain(small(log), Fr::ONE)?;
    let n = d.size();
    let [x1, x2] = [n - 1, n - 2].map(|i| x * d.element(i));
    let Some(slope) = (x2 - x1).inverse().map(|i| (values.1 - values.0) * i) else {
        return Ok(false);
    };
    let line = g * (values.0 - slope * x1) + set.0[1] * slope;
    let zeros = set.1 .1 - set.1 .0 * (x1 + x2) + two * (x1 * x2);
    let old = e(&(coms.0 - line), &two) == e(&ends.0, &zeros);
    let (k, c, l) = conditions(log, x, values.0, values.1)?;
    let zero = x.pow([n as u64]) - Fr::ONE;
    let left = coms.0 * k - coms.1 * zero + g * c + ends.1 * x;
    let factor = g * l + set.0[most(log) - 1] * zero;
    Ok(opening && place && old && e(&left, &two) == e(&factor, &z) + e(&ends.1, &set.1 .0))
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
