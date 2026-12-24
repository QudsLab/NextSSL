//! SuperNova folding of instances of several circuits. The scheme steps follow argumentcomputer/arecibo commit
//! 8997d733aa69, src/supernova/, and microsoft/Nova commit 01b1e2d662a8, src/nifs.rs, over BLS12-381; the folded
//! instances are opened, the recursion over a cycle of curves is left out; the big-number or group arithmetic is the
//! crate named in algo.toml. Parameters: a list of rank-1 constraint systems over the scalar field of BLS12-381, or
//! nothing for two small ones; the setup is the same bytes, there is no secret in it. Statement: a list with the number
//! of the circuit (4 bytes, little endian) and the public inputs of every instance. Witness: a list with the private
//! values of every instance. The first thing folded is a random instance, which hides the private values.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::PairingOutput,
    short_weierstrass::Projective,
};
use ark_ff::{field_hashers::DefaultFieldHasher, AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha256, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const LABEL: &[u8] = b"nextssl-zk-supernova-v1";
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

fn sides(c: &Circuit, z: &[Fr]) -> [Vec<Fr>; 3] {
    let side = |f: fn(&(Lc, Lc, Lc)) -> &Lc| c.2.iter().map(|r| dot(f(r), z)).collect();
    [side(|r| &r.0), side(|r| &r.1), side(|r| &r.2)]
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

/// A relaxed instance a b = u c + e: commitment to e, u, commitment to the private values, public inputs.
#[derive(Clone)]
struct Instance(P1, Fr, P1, Vec<Fr>);
type Sent = (P1, Fr, P1, Vec<Fr>);
/// Private values, their blinding, the blinding of e.
type Opened = (Vec<Fr>, Fr, Fr);

/// What a b - u c leaves over.
fn error(c: &Circuit, u: Fr, z: &[Fr]) -> Vec<Fr> {
    let [a, b, o] = sides(c, z);
    a.iter()
        .zip(&b)
        .zip(&o)
        .map(|((a, b), o)| *a * b - u * o)
        .collect()
}

impl Instance {
    /// Folds in an instance that is not relaxed.
    fn fold(&mut self, x: &[Fr], w: P1, t: P1, r: Fr) {
        self.0 += t * r;
        self.1 += r;
        self.2 += w * r;
        self.3 = mix(&self.3, x, r);
    }
    fn opens(&self, c: &Circuit, k: &Key, o: &Opened) -> bool {
        let z = row(self.1, &self.3, &o.0);
        z.len() == c.1 as usize
            && k.commit(&o.0, o.1) == self.2
            && k.commit(&error(c, self.1, &z), o.2) == self.0
    }
}

/// A random instance: it hides everything that is folded into it.
fn mask(c: &Circuit, k: &Key, rng: &mut dyn EntropySource) -> Result<(Instance, Opened)> {
    let mut some = |n: usize| (0..n).map(|_| draw(rng)).collect::<Result<Vec<_>>>();
    let (x, w, s) = (some(c.0 as usize)?, some(sizes(c).0)?, some(3)?);
    let e = error(c, s[0], &row(s[0], &x, &w));
    Ok((
        Instance(k.commit(&e, s[2]), s[0], k.commit(&w, s[1]), x),
        (w, s[1], s[2]),
    ))
}

/// Folds the instance (x, w) in; gives the commitments to w and to the cross terms.
fn fold(
    c: &Circuit,
    k: &Key,
    ch: &mut Channel,
    run: (&mut Instance, &mut Opened),
    new: (&[Fr], &[Fr]),
    rng: &mut dyn EntropySource,
) -> Result<(P1, P1)> {
    let (big, ours) = run;
    let (x, w) = new;
    let (rw, rt) = (draw(rng)?, draw(rng)?);
    let [a, b, o] = sides(c, &row(big.1, &big.3, &ours.0));
    let [p, q, s] = sides(c, &row(Fr::ONE, x, w));
    let t: Vec<Fr> = (0..a.len())
        .map(|i| a[i] * q[i] + p[i] * b[i] - big.1 * s[i] - o[i])
        .collect();
    let sent = (k.commit(w, rw), k.commit(&t, rt));
    ch.absorb(&sent);
    let r = ch.challenge();
    big.fold(x, sent.0, sent.1, r);
    *ours = (mix(&ours.0, w, r), ours.1 + r * rw, ours.2 + r * rt);
    Ok(sent)
}

/// The circuits of the parameters; without parameters x^3 + x + 5 = y and one with x (x - 1) = 0 and other products.
fn circuits(params: &[u8]) -> Result<Vec<Circuit>> {
    if params.is_empty() {
        let lc = |l: &[(u32, i64)]| l.iter().map(|(i, v)| (*i, Fr::from(*v))).collect::<Lc>();
        let rows = vec![
            (lc(&[(3, 1)]), lc(&[(4, 1)]), lc(&[(5, 1)])),
            (lc(&[(5, 2), (1, 3)]), lc(&[(5, 1), (0, -4)]), lc(&[(6, 1)])),
            (lc(&[(6, 1), (3, 1)]), lc(&[(0, 1)]), lc(&[(2, 1)])),
            (lc(&[(3, 1), (0, -1)]), lc(&[(3, 1)]), lc(&[])),
            (
                lc(&[(4, 1)]),
                lc(&[(4, 1), (1, 1)]),
                lc(&[(4, 1), (4, 6), (1, 7)]),
            ),
        ];
        return Ok(vec![circuit(&[])?, (2, 7, rows)]);
    }
    let v: Vec<Circuit> = all(params)?;
    if v.is_empty() || v.len() > 64 {
        return Err(Error::InvalidInput("1 to 64 circuits"));
    }
    v.iter().map(|c| circuit(&enc(c))).collect()
}

/// Every instance names its circuit.
type Claims = Vec<(u32, Vec<Fr>)>;

fn claims(c: &[Circuit], statement: &[u8]) -> Result<Claims> {
    let v: Claims = all(statement)?;
    let fits =
        |(i, x): &(u32, Vec<Fr>)| c.get(*i as usize).is_some_and(|c| c.0 as usize == x.len());
    if v.is_empty() || v.len() > 1 << 16 || !v.iter().all(fits) {
        return Err(Error::InvalidInput(
            "wrong circuit or number of public inputs",
        ));
    }
    Ok(v)
}

/// One running instance for each circuit, the steps, the opened instances.
type Proof = (Vec<Sent>, Vec<(P1, P1)>, Vec<Opened>);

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
    circuits(params)?;
    let _ = rng;
    Ok(params.to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let c = circuits(setup)?;
    let x = claims(&c, statement)?;
    let k = Key::new(
        c.iter()
            .map(|c| sizes(c).0.max(sizes(c).1))
            .max()
            .unwrap_or(0),
    )?;
    let mut ch = Channel::new(&[setup, statement]);
    let w: Zeroizing<Vec<Vec<Fr>>> = Zeroizing::new(all(witness)?);
    if w.len() != x.len() {
        return Err(Error::InvalidInput(
            "one list of private values for every instance",
        ));
    }
    let mut runs = Vec::new();
    for c in &c {
        runs.push(mask(c, &k, rng)?);
    }
    let first: Vec<Sent> = runs
        .iter()
        .map(|(b, _)| (b.0, b.1, b.2, b.3.clone()))
        .collect();
    ch.absorb(&first);
    let mut steps = Vec::new();
    for ((i, x), w) in x.iter().zip(w.iter()) {
        let (c, run) = (&c[*i as usize], &mut runs[*i as usize]);
        let z = row(Fr::ONE, x, w);
        if z.len() != c.1 as usize || error(c, Fr::ONE, &z).iter().any(|e| *e != Fr::ZERO) {
            return Err(Error::InvalidInput(
                "the witness does not satisfy the circuit",
            ));
        }
        steps.push(fold(c, &k, &mut ch, (&mut run.0, &mut run.1), (x, w), rng)?);
    }
    let proof: Proof = (first, steps, runs.into_iter().map(|r| r.1).collect());
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let c = circuits(setup)?;
    let x = claims(&c, statement)?;
    let k = Key::new(
        c.iter()
            .map(|c| sizes(c).0.max(sizes(c).1))
            .max()
            .unwrap_or(0),
    )?;
    let mut ch = Channel::new(&[setup, statement]);
    let (first, steps, ours): Proof = all(proof)?;
    let sizes = [first.len(), ours.len(), steps.len()] == [c.len(), c.len(), x.len()];
    if !sizes || first.iter().zip(&c).any(|(f, c)| f.3.len() != c.0 as usize) {
        return Ok(false);
    }
    ch.absorb(&first);
    let mut runs: Vec<Instance> = first
        .into_iter()
        .map(|f| Instance(f.0, f.1, f.2, f.3))
        .collect();
    for ((i, x), s) in x.iter().zip(&steps) {
        ch.absorb(s);
        runs[*i as usize].fold(x, s.0, s.1, ch.challenge());
    }
    Ok(runs
        .iter()
        .zip(&c)
        .zip(&ours)
        .all(|((r, c), o)| r.opens(c, &k, o)))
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
