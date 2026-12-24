//! GKR proof for a layered arithmetic circuit. The scheme steps follow Consensys/gnark-crypto commit b7834396a808,
//! ecc/bls12-381/fr/gkr/gkr.go, with addition and multiplication gates between neighbouring layers; the big-number or
//! group arithmetic is the crate named in algo.toml. Parameters: number of inputs and layers of addition and
//! multiplication gates, or nothing for a small circuit; the setup is the same bytes. Statement: inputs and outputs.
//! There is no witness: the proof lets the verifier skip the evaluation of the inner layers.

use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

const LABEL: &[u8] = b"nextssl-zk-gkr-v1";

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

/// Values at `r` of the Lagrange polynomials for the points 0, ..., n - 1.
fn weights(n: usize, r: Fr) -> Vec<Fr> {
    let point = |i: usize| Fr::from(i as u64);
    let one = |i: usize| {
        let others = (0..n).filter(|j| *j != i);
        let (a, b) = others.fold((Fr::ONE, Fr::ONE), |(a, b), j| {
            (a * (r - point(j)), b * (point(i) - point(j)))
        });
        // the points are distinct
        a * b.inverse().unwrap_or(Fr::ZERO)
    };
    (0..n).map(one).collect()
}

fn dots(a: &[Fr], b: &[Fr]) -> Fr {
    a.iter().zip(b).map(|(a, b)| *a * b).sum()
}

/// Fixes the first coordinate (the lowest bit of the index) of a table over the cube.
fn bind(t: &mut Vec<Fr>, r: Fr) {
    *t = t.chunks(2).map(|c| c[0] + r * (c[1] - c[0])).collect();
}

/// Sumcheck for the sum of `f` (degree `d`) of the tables: the messages (values at 0, ..., d) and the point. The tables
/// end as their values at the point.
fn sum_prove(
    ch: &mut Channel,
    t: &mut [Vec<Fr>],
    d: usize,
    f: &dyn Fn(&[Fr]) -> Fr,
) -> (Vec<Vec<Fr>>, Vec<Fr>) {
    let (mut messages, mut point) = (Vec::new(), Vec::new());
    while t[0].len() > 1 {
        let mut m = vec![Fr::ZERO; d + 1];
        for i in 0..t[0].len() / 2 {
            let mut v: Vec<Fr> = t.iter().map(|t| t[2 * i]).collect();
            let step: Vec<Fr> = t.iter().map(|t| t[2 * i + 1] - t[2 * i]).collect();
            for m in &mut m {
                *m += f(&v);
                v.iter_mut().zip(&step).for_each(|(v, s)| *v += s);
            }
        }
        ch.absorb(&m);
        let r = ch.challenge();
        t.iter_mut().for_each(|t| bind(t, r));
        messages.push(m);
        point.push(r);
    }
    (messages, point)
}

/// The value the function must have at the point, and the point.
fn sum_verify(
    ch: &mut Channel,
    m: &[Vec<Fr>],
    n: usize,
    d: usize,
    claim: Fr,
) -> Option<(Fr, Vec<Fr>)> {
    let (mut claim, mut point) = (claim, Vec::new());
    if m.len() != n {
        return None;
    }
    for m in m {
        if m.len() != d + 1 || m[0] + m[1] != claim {
            return None;
        }
        ch.absorb(m);
        let r = ch.challenge();
        claim = dots(&weights(d + 1, r), m);
        point.push(r);
    }
    Some((claim, point))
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

/// Layers from the output down: every gate is (multiplication?, left, right) with places in the layer below.
type Layers = Vec<Vec<(u32, u32, u32)>>;
/// Number of inputs, layers.
type Net = (u32, Layers);

/// The circuit of the parameters; without parameters (a b + c d) (a b c d) and a b + c d + a b c d.
fn net(params: &[u8]) -> Result<Net> {
    if params.is_empty() {
        let low = vec![(1, 0, 1), (1, 2, 3)];
        return Ok((
            4,
            vec![vec![(1, 0, 1), (0, 0, 1)], vec![(0, 0, 1), (1, 0, 1)], low],
        ));
    }
    let n: Net = all(params)?;
    let size = |n: usize| (2..=1 << 10).contains(&n) && n.is_power_of_two();
    let mut below: Vec<usize> = n.1.iter().skip(1).map(Vec::len).collect();
    below.push(n.0 as usize);
    let fits = |(l, b): (&Vec<(u32, u32, u32)>, &usize)| {
        size(l.len()) && l.iter().all(|g| g.0 < 2 && (g.1.max(g.2) as usize) < *b)
    };
    if n.1.is_empty() || !size(n.0 as usize) || !n.1.iter().zip(&below).all(fits) {
        return Err(Error::InvalidInput("the circuit is not well formed"));
    }
    Ok(n)
}

/// Inputs and outputs.
fn ends(n: &Net, statement: &[u8]) -> Result<(Vec<Fr>, Vec<Fr>)> {
    let (x, y): (Vec<Fr>, Vec<Fr>) = all(statement)?;
    if x.len() != n.0 as usize || y.len() != n.1[0].len() {
        return Err(Error::InvalidInput("wrong number of inputs or outputs"));
    }
    Ok((x, y))
}

/// Sumcheck messages of a layer and the two values of the layer below.
type Step = (Vec<Vec<Fr>>, (Fr, Fr));

/// Weight of the products, weight of the sums, left, right.
fn mix(v: &[Fr]) -> Fr {
    v[0] * v[2] * v[3] + v[1] * (v[2] + v[3])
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
    net(params)?;
    let _ = rng;
    Ok(params.to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    Len::fixed(0).check("witness", witness.len())?;
    let _ = rng;
    let net = net(setup)?;
    let (x, y) = ends(&net, statement)?;
    let mut values = vec![x];
    for l in net.1.iter().rev() {
        let b = &values[values.len() - 1];
        let gate = |g: &(u32, u32, u32)| {
            let (l, r) = (b[g.1 as usize], b[g.2 as usize]);
            if g.0 == 1 {
                l * r
            } else {
                l + r
            }
        };
        let up = l.iter().map(gate).collect();
        values.push(up);
    }
    if values.pop() != Some(y) {
        return Err(Error::InvalidInput("the outputs are wrong"));
    }
    let mut ch = Channel::new(&[setup, statement]);
    let mut scale = corners(
        &(0..net.1[0].len().ilog2())
            .map(|_| ch.challenge())
            .collect::<Vec<_>>(),
    );
    let mut proof: Vec<Step> = Vec::new();
    for (l, b) in net.1.iter().zip(values.iter().rev()) {
        let n = b.len();
        let mut t = vec![vec![Fr::ZERO; n * n]; 2];
        for (g, s) in l.iter().zip(&scale) {
            t[1 - g.0 as usize][g.1 as usize + n * g.2 as usize] += s;
        }
        t.push((0..n * n).map(|i| b[i % n]).collect());
        t.push((0..n * n).map(|i| b[i / n]).collect());
        let (messages, point) = sum_prove(&mut ch, &mut t, 3, &mix);
        let ends = (t[2][0], t[3][0]);
        ch.absorb(&ends);
        let alpha = ch.challenge();
        let (p, r) = point.split_at(n.ilog2() as usize);
        scale = corners(p)
            .iter()
            .zip(corners(r))
            .map(|(p, r)| *p + alpha * r)
            .collect();
        proof.push((messages, ends));
    }
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let net = net(setup)?;
    let (x, y) = ends(&net, statement)?;
    let proof: Vec<Step> = all(proof)?;
    if proof.len() != net.1.len() {
        return Ok(false);
    }
    let mut ch = Channel::new(&[setup, statement]);
    let mut scale = corners(
        &(0..y.len().ilog2())
            .map(|_| ch.challenge())
            .collect::<Vec<_>>(),
    );
    let mut claim = dots(&scale, &y);
    for (k, (l, (messages, ends))) in net.1.iter().zip(&proof).enumerate() {
        let n = net.1.get(k + 1).map_or(x.len(), Vec::len);
        let bits = n.ilog2() as usize;
        let Some((value, point)) = sum_verify(&mut ch, messages, 2 * bits, 3, claim) else {
            return Ok(false);
        };
        let (p, r) = point.split_at(bits);
        let (left, right) = (corners(p), corners(r));
        let mut v = [Fr::ZERO, Fr::ZERO, ends.0, ends.1];
        for (g, s) in l.iter().zip(&scale) {
            v[1 - g.0 as usize] += left[g.1 as usize] * right[g.2 as usize] * s;
        }
        if value != mix(&v) {
            return Ok(false);
        }
        ch.absorb(ends);
        let alpha = ch.challenge();
        claim = ends.0 + alpha * ends.1;
        scale = left
            .iter()
            .zip(&right)
            .map(|(p, r)| *p + alpha * r)
            .collect();
    }
    Ok(claim == dots(&scale, &x))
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
}
