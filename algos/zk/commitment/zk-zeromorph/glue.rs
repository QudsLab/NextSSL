//! Zeromorph multilinear polynomial commitment over BLS12-381. The scheme steps follow hadasz/plonkish_basefold commit
//! c29f08653121, plonkish_backend/src/pcs/multilinear/zeromorph.rs; the big-number or group arithmetic is the crate
//! named in algo.toml. Statement: commitment, point (1 to 4 coordinates) and value. Witness: the values of the
//! polynomial on the corners of the cube; bit k of the index belongs to coordinate k. The opening does not hide the
//! polynomial. The trapdoor of the setup is dropped; whoever knows it can forge.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const LABEL: &[u8] = b"nextssl-zk-zeromorph-v1";
/// Most coefficients (or values on the cube) of one polynomial.
const SIZE: usize = 16;

/// Commitment, point, value.
type Claim = (P1, Vec<Fr>, Fr);

fn sum<G: PrimeGroup<ScalarField = Fr>>(points: &[G], z: &[Fr]) -> G {
    points.iter().zip(z).map(|(p, z)| *p * z).sum()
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

/// The values on the cube; there must be 2^n of them.
fn values(witness: &[u8], x: &[Fr]) -> Result<Zeroizing<Vec<Fr>>> {
    let f: Vec<Fr> = all(witness)?;
    if x.is_empty() || x.len() > 4 || f.len() != 1 << x.len() {
        return Err(Error::InvalidInput("wrong number of values"));
    }
    Ok(Zeroizing::new(f))
}

fn dot(a: &[Fr], b: &[Fr]) -> Fr {
    a.iter().zip(b).map(|(a, b)| *a * b).sum()
}

/// The powers of the secret point in G1; in G2 its powers SIZE - 2^n for n = 0 to 4, and the point itself.
type Setup = (Vec<P1>, Vec<P2>, P2);
/// Commitments to the quotients and to their shifted sum, and the opening.
type Proof = (Vec<P1>, P1, P1);

fn load(setup: &[u8]) -> Result<Setup> {
    let s: Setup = all(setup)?;
    if s.0.len() != SIZE || s.1.len() != 5 {
        return Err(Error::InvalidInput("bad setup"));
    }
    Ok(s)
}

/// The challenges x and z.
fn challenges(statement: &[u8], q: &Vec<P1>, hat: &P1) -> (Fr, Fr) {
    let t = [statement, &enc(q), &enc(hat)].concat();
    (scalar(&[b"x", &t]), scalar(&[b"z", &t]))
}

/// The factors of the value and of the quotients in the polynomial that is zero at x.
fn factors(y: Fr, x: Fr, z: Fr, u: &[Fr]) -> Result<(Fr, Vec<Fr>)> {
    let size = 1u64 << u.len();
    let top = x.pow([size]) - Fr::ONE;
    let mut v = Vec::new();
    for i in 0..=u.len() {
        let d = (x.pow([1u64 << i]) - Fr::ONE).inverse();
        v.push(top * d.ok_or(Error::InvalidInput("unusable challenge"))?);
    }
    let one = |(i, u): (usize, &Fr)| {
        let p = 1u64 << i;
        -(y.pow([i as u64]) * x.pow([size - p]) + z * (x.pow([p]) * v[i + 1] - v[i] * u))
    };
    Ok((-v[0] * z, u.iter().enumerate().map(one).collect()))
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
wire!(P1 P2 Gt Fr u8);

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

fn setup(rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let t = draw(rng)?;
    let power = |i: usize| t.pow([i as u64]);
    let s: Setup = (
        (0..SIZE).map(|i| P1::generator() * power(i)).collect(),
        (0..5)
            .map(|n| P2::generator() * power(SIZE - (1 << n)))
            .collect(),
        P2::generator() * t,
    );
    Ok(enc(&s).to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    _rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let s = load(setup)?;
    let (c, u, v): Claim = all(statement)?;
    let f = values(witness, &u)?;
    if sum(&s.0, &f) != c || dot(&f, &corners(&u)) != v {
        return Err(Error::InvalidInput(
            "the witness does not open the commitment",
        ));
    }
    // f - v = sum of (X_i - u_i) q_i, from the last coordinate down
    let mut q = Vec::new();
    let mut r = f.clone();
    for u in u.iter().rev() {
        let (a, b) = r.split_at(r.len() / 2);
        let d: Vec<Fr> = a.iter().zip(b).map(|(a, b)| *b - a).collect();
        let next = a.iter().zip(&d).map(|(a, d)| *a + *d * u).collect();
        r = Zeroizing::new(next);
        q.insert(0, d);
    }
    let cq: Vec<P1> = q.iter().map(|q| sum(&s.0, q)).collect();
    let y = scalar(&[b"y", &[statement, &enc(&cq)].concat()]);
    let mut g = vec![Fr::ZERO; f.len()];
    for (i, q) in q.iter().enumerate() {
        let at = f.len() - q.len();
        g[at..]
            .iter_mut()
            .zip(q)
            .for_each(|(g, q)| *g += y.pow([i as u64]) * q);
    }
    let hat = sum(&s.0, &g);
    let (x, z) = challenges(statement, &cq, &hat);
    let (constant, k) = factors(y, x, z, &u)?;
    g.iter_mut().zip(f.iter()).for_each(|(g, f)| *g += z * f);
    g[0] += constant * v;
    for (q, k) in q.iter().zip(&k) {
        g.iter_mut().zip(q).for_each(|(g, q)| *g += *k * q);
    }
    // divide by X - x and shift to the top, which bounds the degree
    let mut carry = Fr::ZERO;
    for g in g.iter_mut().rev() {
        let next = carry * x + *g;
        *g = core::mem::replace(&mut carry, next);
    }
    let proof: Proof = (cq, hat, sum(&s.0[SIZE - f.len()..], &g));
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let s = load(setup)?;
    let (c, u, v): Claim = all(statement)?;
    let (q, hat, w): Proof = all(proof)?;
    if u.is_empty() || u.len() > 4 || q.len() != u.len() {
        return Ok(false);
    }
    let y = scalar(&[b"y", &[statement, &enc(&q)].concat()]);
    let (x, z) = challenges(statement, &q, &hat);
    let (constant, k) = factors(y, x, z, &u)?;
    let c = hat + c * z + P1::generator() * (constant * v) + sum(&q, &k);
    Ok(e(&c, &s.1[u.len()]) == e(&w, &(s.2 - P2::generator() * x)))
}

struct S;

impl Zk for S {
    fn setup(&self, params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
        Len::fixed(0).check("params", params.len())?;
        setup(rng)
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
        assert!(setup(&mut Stream(8)).is_ok());
        assert!(!verify(&setup(&mut Stream(8)).unwrap(), &[7; 40], &[9; 77]).unwrap_or(false));
    }
}
