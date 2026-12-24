//! ProtoStar accumulation of many instances of a circuit. The scheme steps follow the paper (section 3) and
//! hadasz/plonkish_basefold commit c29f08653121, plonkish/plonkish_backend/src/accumulation/protostar.rs, for a rank-1
//! constraint system over BLS12-381; the accumulator is opened, the recursion over a cycle of curves is left out; the
//! big-number or group arithmetic is the crate named in algo.toml. Parameters: a rank-1 constraint system over the
//! scalar field of BLS12-381 (public inputs, variables, rows of linear combinations), or nothing for x^3 + x + 5 = y;
//! the setup is the same bytes, there is no secret in it. Statement: a list with the public inputs of every instance.
//! Witness: a list with the private values of every instance. The proof is short but not zero-knowledge.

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

const LABEL: &[u8] = b"nextssl-zk-protostar-v1";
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

/// The accumulator: public inputs, u, the challenge, commitments to the private values and to the powers of the challenge,
/// what is left over in the combined rows, commitment to what is left over in the rules of the powers.
struct Total {
    x: Vec<Fr>,
    u: Fr,
    b: Fr,
    w: P1,
    p: P1,
    e: Fr,
    d: P1,
}

/// Commitments to the private values, to the powers and to their cross terms, cross terms of the combined rows.
type Step = ((P1, P1, P1), (Fr, Fr));
/// The steps, and the private values and the powers of the accumulator.
type Proof = (Vec<Step>, Vec<Fr>, Vec<Fr>);

/// The rules p[0] = u and p[i + 1] u = p[i] b with u and b from another instance: what is left over.
fn rules(p: &[Fr], u: Fr, other: (Fr, Fr)) -> Vec<Fr> {
    let mut o = vec![(p[0] - u) * other.0];
    o.extend(p.windows(2).map(|p| p[1] * other.0 - p[0] * other.1));
    o
}

fn combined(p: &[Fr], s: &[Vec<Fr>; 3], u: Fr) -> Fr {
    (0..p.len())
        .map(|i| p[i] * (s[0][i] * s[1][i] - u * s[2][i]))
        .sum()
}

impl Total {
    fn new(c: &Circuit) -> Self {
        let (zero, none) = (Fr::ZERO, P1::default());
        Self {
            x: vec![zero; c.0 as usize],
            u: zero,
            b: zero,
            w: none,
            p: none,
            e: zero,
            d: none,
        }
    }
    fn fold(&mut self, x: &[Fr], b: Fr, s: &Step, r: Fr) {
        self.x = mix(&self.x, x, r);
        self.u += r;
        self.b += b * r;
        self.w += s.0 .0 * r;
        self.p += s.0 .1 * r;
        self.d += s.0 .2 * r;
        self.e += r * (s.1 .0 + r * s.1 .1);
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
    let mut run = Total::new(&c);
    let m = sizes(&c).1;
    let (mut wide, mut powers) = (
        Zeroizing::new(vec![Fr::ZERO; sizes(&c).0]),
        vec![Fr::ZERO; m],
    );
    let mut steps: Vec<Step> = Vec::new();
    for (x, w) in x.iter().zip(w.iter()) {
        let com = k.commit(w, Fr::ZERO);
        ch.absorb(&com);
        let b = ch.challenge();
        let p: Vec<Fr> = core::iter::successors(Some(Fr::ONE), |p| Some(*p * b))
            .take(m)
            .collect();
        let cross = mix(
            &rules(&powers, run.u, (Fr::ONE, b)),
            &rules(&p, Fr::ONE, (run.u, run.b)),
            Fr::ONE,
        );
        let s = [
            sides(&c, &row(run.u, &run.x, &wide)),
            sides(&c, &row(Fr::ONE, x, w)),
        ];
        // the combined rows are a cubic in the folding number; two of its values give the middle coefficients
        let at = |r: Fr| {
            let both = [0, 1, 2].map(|i| mix(&s[0][i], &s[1][i], r));
            combined(&mix(&powers, &p, r), &both, run.u + r) - run.e
        };
        let (one, minus) = (at(Fr::ONE), at(-Fr::ONE));
        let half = Fr::from(2u64).inverse().unwrap_or(Fr::ZERO);
        let terms = ((one - minus) * half, (one + minus) * half);
        let coms = (k.commit(&p, Fr::ZERO), k.commit(&cross, Fr::ZERO));
        ch.absorb(&(coms, terms));
        let r = ch.challenge();
        let step = ((com, coms.0, coms.1), terms);
        run.fold(x, b, &step, r);
        *wide = mix(&wide, w, r);
        powers = mix(&powers, &p, r);
        steps.push(step);
    }
    let proof: Proof = (steps, wide.to_vec(), powers);
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let c = circuit(setup)?;
    let x = publics(&c, statement)?;
    let k = Key::new(sizes(&c).0.max(sizes(&c).1))?;
    let mut ch = Channel::new(&[setup, statement]);
    let (steps, wide, powers): Proof = all(proof)?;
    if steps.len() != x.len() || wide.len() != sizes(&c).0 || powers.len() != sizes(&c).1 {
        return Ok(false);
    }
    let mut run = Total::new(&c);
    for (x, s) in x.iter().zip(&steps) {
        ch.absorb(&s.0 .0);
        let b = ch.challenge();
        ch.absorb(&((s.0 .1, s.0 .2), s.1));
        run.fold(x, b, s, ch.challenge());
    }
    let s = sides(&c, &row(run.u, &run.x, &wide));
    let rows = combined(&powers, &s, run.u) == run.e;
    let kept = k.commit(&rules(&powers, run.u, (run.u, run.b)), Fr::ZERO) == run.d;
    Ok(rows && kept && k.commit(&wide, Fr::ZERO) == run.w && k.commit(&powers, Fr::ZERO) == run.p)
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
