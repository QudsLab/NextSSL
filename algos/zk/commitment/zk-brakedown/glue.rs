//! Brakedown multilinear polynomial commitment with a linear-time code. The scheme steps follow
//! hadasz/plonkish_basefold commit c29f08653121, plonkish/plonkish_backend/src/util/code/brakedown.rs (BrakedownSpec6)
//! and src/pcs/multilinear/brakedown.rs; the big-number or group arithmetic is the crate named in algo.toml. Statement:
//! root of the tree, point (bit k of the index belongs to coordinate k) and value. Witness: the 2^n values on the
//! corners of the cube. The proof is not zero-knowledge.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-brakedown-v1";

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

fn dots(a: &[Fr], b: &[Fr]) -> Fr {
    a.iter().zip(b).map(|(a, b)| *a * b).sum()
}

/// Security level, and the numbers of the paper's sixth set: sizes of the smaller message and of the distance, rate.
const LAMBDA: f64 = 128.0;
const ALPHA: f64 = 0.2380;
const BETA: f64 = 0.1205;
const R: f64 = 1.720;
/// Messages up to this length get a Reed-Solomon code; bits of the field.
const BASE: usize = 20;
const BITS: f64 = 255.0;

/// A sparse matrix: for every input the outputs it goes to, with their weights.
type Sparse = (usize, Vec<Vec<(usize, Fr)>>);

fn up(x: f64) -> usize {
    x.ceil() as usize
}

fn entropy(p: f64) -> f64 {
    -p * p.log2() - (1.0 - p) * (1.0 - p).log2()
}

/// Outputs for each input of the matrices for a message of length `n`.
fn degrees(n: usize) -> (usize, usize) {
    let n = n as f64;
    let (mu, nu) = (R - 1.0 - R * ALPHA, BETA + ALPHA * BETA + 0.03);
    let near = up(1.28 * BETA * n).max(up(BETA * n) + 4);
    let far = 110.0 / n + entropy(BETA) + ALPHA * entropy(1.28 * BETA / ALPHA);
    let c = near.min(up(far / (BETA * (ALPHA / (1.28 * BETA)).log2())));
    let near = up((2.0 * BETA + ((R - 1.0) + 110.0 / n) / BITS) * n);
    let far = R * ALPHA * entropy(BETA / R) + mu * entropy(nu / mu) + 110.0 / n;
    (c, near.min(up(far / (ALPHA * BETA * (mu / nu).log2()))))
}

/// A matrix from a hash: `d` different places below `m` for each of the `n` inputs.
fn sparse(name: &[u8], n: usize, m: usize, d: usize) -> Sparse {
    let row = |i: usize| {
        let mut places = Vec::new();
        let mut k = 0u32;
        while places.len() < d {
            let h = hash(&[b"place", name, &(i as u32).to_be_bytes(), &k.to_be_bytes()]);
            let p = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) as usize % m;
            if !places.contains(&p) {
                places.push(p);
            }
            k += 1;
        }
        let weight = |p: &usize| {
            scalar(&[
                b"weight",
                name,
                &(i as u32).to_be_bytes(),
                &(*p as u32).to_be_bytes(),
            ])
        };
        places.iter().map(|p| (*p, weight(p))).collect()
    };
    (m, (0..n).map(row).collect())
}

fn apply(m: &Sparse, v: &[Fr]) -> Vec<Fr> {
    let mut o = vec![Fr::ZERO; m.0];
    m.1.iter()
        .zip(v)
        .for_each(|(r, v)| r.iter().for_each(|(i, w)| o[*i] += *w * v));
    o
}

/// The matrices A and B of every level.
fn code(mut n: usize) -> Vec<(Sparse, Sparse)> {
    let mut levels = Vec::new();
    while n > BASE {
        let m = up(n as f64 * ALPHA);
        let inner = up(m as f64 * R);
        let last = up(n as f64 * R) - n - inner;
        let (c, d) = degrees(n);
        let name = (n as u32).to_be_bytes();
        let b = sparse(&[&b"B"[..], &name].concat(), inner, last, d.min(last));
        levels.push((sparse(&[&b"A"[..], &name].concat(), n, m, c.min(m)), b));
        n = m;
    }
    levels
}

/// Message, code word of A times the message, B times that code word.
fn encode(levels: &[(Sparse, Sparse)], v: &[Fr]) -> Vec<Fr> {
    let Some(((a, b), rest)) = levels.split_first() else {
        let at = |i: usize| {
            v.iter()
                .rev()
                .fold(Fr::ZERO, |s, c| s * Fr::from(i as u64 + 1) + c)
        };
        return (0..up(v.len() as f64 * R)).map(at).collect();
    };
    let inner = encode(rest, &apply(a, v));
    let last = apply(b, &inner);
    [v, &inner, &last].concat()
}

/// Columns to open: the distance is BETA / R, and a third of it counts.
fn queries() -> usize {
    up(-LAMBDA / (1.0 - BETA / R / 3.0).log2())
}

/// Root of the tree over the columns, point, value.
type Claim = (Hash, Vec<Fr>, Fr);

fn load(statement: &[u8]) -> Result<(Claim, usize)> {
    let c: Claim = all(statement)?;
    if !(1..=24).contains(&c.1.len()) {
        return Err(Error::InvalidInput("the point needs 1 to 24 coordinates"));
    }
    // columns: the larger half of the coordinates, at least 2^5 where there are enough
    let low = c.1.len().div_ceil(2).max(5).min(c.1.len());
    Ok((c, low))
}

/// Different columns in the order in which they come.
fn places(ch: &mut Channel, n: usize) -> Vec<usize> {
    let mut o = Vec::new();
    for _ in 0..queries() {
        let i = ch.index(1 << 20) % n;
        if !o.contains(&i) {
            o.push(i);
        }
    }
    o
}

fn combine(rows: &[Vec<Fr>], w: &[Fr]) -> Vec<Fr> {
    (0..rows[0].len())
        .map(|i| rows.iter().zip(w).map(|(r, w)| r[i] * w).sum())
        .collect()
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
    if !params.is_empty() {
        return Err(Error::InvalidInput("this proof has no parameters"));
    }
    let _ = rng;
    Ok(Vec::new())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    Len::fixed(0).check("setup", setup.len())?;
    let _ = rng;
    let ((want, x, y), low) = load(statement)?;
    let f: Zeroizing<Vec<Fr>> = Zeroizing::new(all(witness)?);
    if f.len() != 1 << x.len() || dots(&f, &corners(&x)) != y {
        return Err(Error::InvalidInput(
            "the witness does not open the commitment",
        ));
    }
    let rows: Vec<Vec<Fr>> = f.chunks(1 << low).map(<[Fr]>::to_vec).collect();
    let levels = code(1 << low);
    let words: Vec<Vec<Fr>> = rows.iter().map(|r| encode(&levels, r)).collect();
    let n = words[0].len();
    let mut columns: Vec<Vec<Fr>> = (0..n)
        .map(|i| words.iter().map(|w| w[i]).collect())
        .collect();
    columns.resize(n.next_power_of_two(), Vec::new());
    let t = tree(&columns);
    if root(&t) != want {
        return Err(Error::InvalidInput(
            "the witness does not open the commitment",
        ));
    }
    let mut ch = Channel::new(&[statement]);
    let r: Vec<Fr> = rows.iter().map(|_| ch.challenge()).collect();
    let sums = (combine(&rows, &r), combine(&rows, &corners(&x[low..])));
    ch.absorb(&sums);
    let opened: Vec<Opening> = places(&mut ch, n)
        .into_iter()
        .map(|i| (columns[i].clone(), path(&t, i)))
        .collect();
    Ok(enc(&(sums, opened)).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    Len::fixed(0).check("setup", setup.len())?;
    let ((root, x, y), low) = load(statement)?;
    let (sums, opened): ((Vec<Fr>, Vec<Fr>), Vec<Opening>) = all(proof)?;
    let mut ch = Channel::new(&[statement]);
    let rows = 1 << (x.len() - low);
    let r: Vec<Fr> = (0..rows).map(|_| ch.challenge()).collect();
    ch.absorb(&sums);
    let (u, v) = sums;
    if u.len() != 1 << low || v.len() != 1 << low || dots(&v, &corners(&x[..low])) != y {
        return Ok(false);
    }
    let levels = code(1 << low);
    let (u, v, eq) = (encode(&levels, &u), encode(&levels, &v), corners(&x[low..]));
    let n = u.len();
    let places = places(&mut ch, n);
    let good = |(i, o): (&usize, &Opening)| {
        let fits = o.0.len() == rows && leads(&root, n.next_power_of_two(), *i, o);
        fits && dots(&o.0, &r) == u[*i] && dots(&o.0, &eq) == v[*i]
    };
    Ok(places.len() == opened.len() && places.iter().zip(&opened).all(good))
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
