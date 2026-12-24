//! Multilinear polynomial commitment of Papamanthou, Shi and Tamassia over BLS12-381. The scheme steps follow
//! arkworks-rs/poly-commit commit 1eaec5090ba5, poly-commit/src/multilinear_pc/mod.rs; the big-number or group
//! arithmetic is the crate named in algo.toml. Statement: commitment, point (1 to 4 coordinates) and value. Witness:
//! the values of the polynomial on the corners of the cube; bit k of the index belongs to coordinate k. The opening
//! does not hide the polynomial. The trapdoor of the setup is dropped; whoever knows it can forge.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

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

const VARS: usize = 4;

/// For every i the corners of the last coordinates of the secret point: from i on in G1, from i + 1 on in G2; the
/// coordinates themselves in G1.
type Setup = (Vec<Vec<P1>>, Vec<Vec<P2>>, Vec<P1>);

fn load(setup: &[u8]) -> Result<Setup> {
    let s: Setup = all(setup)?;
    let right = |i: usize| s.0[i].len() == 1 << (VARS - i) && s.1[i].len() == 1 << (VARS - i - 1);
    if [s.0.len(), s.1.len(), s.2.len()] != [VARS; 3] || !(0..VARS).all(right) {
        return Err(Error::InvalidInput("bad setup"));
    }
    Ok(s)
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

fn draw(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Fr::from_le_bytes_mod_order(&b[..]))
}

fn setup(rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    fn lift<G: PrimeGroup<ScalarField = Fr>>(v: Vec<Fr>) -> Vec<G> {
        v.into_iter().map(|x| G::generator() * x).collect()
    }
    let t = [draw(rng)?, draw(rng)?, draw(rng)?, draw(rng)?];
    let s: Setup = (
        (0..VARS).map(|i| lift(corners(&t[i..]))).collect(),
        (0..VARS).map(|i| lift(corners(&t[i + 1..]))).collect(),
        lift(t.to_vec()),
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
    let (c, x, y): Claim = all(statement)?;
    let f = values(witness, &x)?;
    let skip = VARS - x.len();
    if sum(&s.0[skip], &f) != c || dot(&f, &corners(&x)) != y {
        return Err(Error::InvalidInput(
            "the witness does not open the commitment",
        ));
    }
    let mut r = f;
    let mut proof = Vec::new();
    for (x, h) in x.iter().zip(&s.1[skip..]) {
        let q: Vec<Fr> = r.chunks(2).map(|p| p[1] - p[0]).collect();
        proof.push(sum(h, &q));
        r = Zeroizing::new(r.chunks(2).zip(&q).map(|(p, q)| p[0] + *q * x).collect());
    }
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let s = load(setup)?;
    let (c, x, y): Claim = all(statement)?;
    let w: Vec<P2> = all(proof)?;
    if x.is_empty() || x.len() > VARS || w.len() != x.len() {
        return Ok(false);
    }
    let g = P1::generator();
    let left = e(&(c - g * y), &P2::generator());
    let terms = s.2[VARS - x.len()..].iter().zip(&x).zip(&w);
    Ok(left == terms.map(|((t, x), w)| e(&(*t - g * x), w)).sum())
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
