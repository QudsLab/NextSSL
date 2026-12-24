//! Hyrax multilinear polynomial commitment over BLS12-381 G1. The scheme steps follow hadasz/plonkish_basefold commit
//! c29f08653121, plonkish_backend/src/pcs/multilinear/hyrax.rs and ipa.rs; the big-number or group arithmetic is the
//! crate named in algo.toml. No trusted setup. The commitment has one point for each row of 4 values. Statement:
//! commitment, point (2 to 4 coordinates) and value. Witness: the values of the polynomial on the corners of the cube;
//! bit k of the index belongs to coordinate k. The opening does not hide the polynomial.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::PairingOutput,
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{field_hashers::DefaultFieldHasher, AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha256, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const LABEL: &[u8] = b"nextssl-zk-hyrax-v1";
/// Values in one row.
const ROW: usize = 4;

/// Commitment to the rows, point, value.
type Claim = (Vec<P1>, Vec<Fr>, Fr);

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

/// Left and right points of every round, and the last coefficient.
type Rounds = (Vec<(P1, P1)>, Fr);

/// The bases and the base of the inner product. Nobody knows a relation between them.
fn bases(n: usize) -> Result<(Vec<P1>, P1)> {
    let g = (0..n as u32).map(|i| hash1(&[b"g", &i.to_be_bytes()]));
    Ok((g.collect::<Result<_>>()?, hash1(&[b"h"])?))
}

/// Challenge of a round and its inverse.
fn challenge(t: &mut Vec<u8>, l: &P1, r: &P1) -> Result<(Fr, Fr)> {
    t.extend_from_slice(&enc(&(*l, *r)));
    let x = scalar(&[b"round", t]);
    Ok((
        x,
        x.inverse()
            .ok_or(Error::InvalidInput("unusable challenge"))?,
    ))
}

/// Shows that `a`, committed under `g`, has the inner product claimed in the transcript `t` with `b`.
fn argue(
    mut t: Vec<u8>,
    mut g: Vec<P1>,
    h: P1,
    mut a: Zeroizing<Vec<Fr>>,
    mut b: Vec<Fr>,
) -> Result<Rounds> {
    let h = h * scalar(&[b"start", &t]);
    let mut rounds = Vec::new();
    while a.len() > 1 {
        let n = a.len() / 2;
        let l = sum(&g[..n], &a[n..]) + h * dot(&a[n..], &b[..n]);
        let r = sum(&g[n..], &a[..n]) + h * dot(&a[..n], &b[n..]);
        let (x, y) = challenge(&mut t, &l, &r)?;
        rounds.push((l, r));
        for i in 0..n {
            g[i] = g[i] + g[n + i] * x;
            a[i] = a[i] + a[n + i] * y;
            b[i] = b[i] + b[n + i] * x;
        }
        g.truncate(n);
        a.truncate(n);
        b.truncate(n);
    }
    Ok((rounds, a[0]))
}

fn check(
    mut t: Vec<u8>,
    c: P1,
    v: Fr,
    mut g: Vec<P1>,
    h: P1,
    mut b: Vec<Fr>,
    p: &Rounds,
) -> Result<bool> {
    if p.0.len() != g.len().ilog2() as usize {
        return Ok(false);
    }
    let h = h * scalar(&[b"start", &t]);
    let mut c = c + h * v;
    for (l, r) in &p.0 {
        let n = g.len() / 2;
        let (x, y) = challenge(&mut t, l, r)?;
        c += *l * y + *r * x;
        for i in 0..n {
            g[i] = g[i] + g[n + i] * x;
            b[i] = b[i] + b[n + i] * x;
        }
        g.truncate(n);
        b.truncate(n);
    }
    Ok(c == g[0] * p.1 + h * (b[0] * p.1))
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

/// RFC 9380 hash to G1 (BLS12381G1_XMD:SHA-256_SSWU_RO_) with `LABEL` as the tag.
fn hash1(parts: &[&[u8]]) -> Result<P1> {
    let bad = |_| Error::Backend("hash to curve");
    MapToCurveBasedHasher::<P1, DefaultFieldHasher<Sha256, 128>, WBMap<g1::Config>>::new(LABEL)
        .and_then(|h| h.hash(&join(parts)))
        .map(Into::into)
        .map_err(bad)
}

fn setup(_rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    // the bases come from hashing: there is no secret
    Ok(Vec::new())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    _rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    Len::fixed(0).check("setup", setup.len())?;
    let (c, u, v): Claim = all(statement)?;
    let f = values(witness, &u)?;
    if u.len() < 2 {
        return Err(Error::InvalidInput("at least two coordinates"));
    }
    let (g, h) = bases(ROW)?;
    let rows: Vec<P1> = f.chunks(ROW).map(|r| sum(&g, r)).collect();
    if rows != c || dot(&f, &corners(&u)) != v {
        return Err(Error::InvalidInput(
            "the witness does not open the commitment",
        ));
    }
    let mut row = Zeroizing::new(vec![Fr::ZERO; ROW]);
    for (r, k) in f.chunks(ROW).zip(corners(&u[2..])) {
        row.iter_mut().zip(r).for_each(|(o, r)| *o += k * r);
    }
    Ok(enc(&argue(statement.to_vec(), g, h, row, corners(&u[..2]))?).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    Len::fixed(0).check("setup", setup.len())?;
    let (c, u, v): Claim = all(statement)?;
    if !(2..=4).contains(&u.len()) || c.len() != 1 << (u.len() - 2) {
        return Ok(false);
    }
    let (g, h) = bases(ROW)?;
    let row = sum(&c, &corners(&u[2..]));
    check(
        statement.to_vec(),
        row,
        v,
        g,
        h,
        corners(&u[..2]),
        &all(proof)?,
    )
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
