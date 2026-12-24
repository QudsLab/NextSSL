//! Sonic proof of a circuit with a universal setup. The scheme steps follow ebfull/sonic commit 6878d63e42e9,
//! src/protocol.rs (create_proof, MultiVerifier) and src/srs.rs; the verifier evaluates the circuit polynomial s
//! itself; the big-number or group arithmetic is the crate named in algo.toml. Parameters: a rank-1 constraint system
//! over the scalar field of BLS12-381 (public inputs, variables, rows of linear combinations), or nothing for x^3 + x +
//! 5 = y. Statement: the public inputs. Witness: the private values. The setup works for circuits up to a size; its
//! trapdoor is dropped, whoever knows it can forge.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};
use sha2::{Digest, Sha512};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const LABEL: &[u8] = b"nextssl-zk-sonic-v1";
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

/// The public inputs of a statement.
fn public(c: &Circuit, statement: &[u8]) -> Result<Vec<Fr>> {
    let v: Vec<Fr> = all(statement)?;
    if v.len() != c.0 as usize {
        return Err(Error::InvalidInput("wrong number of public inputs"));
    }
    Ok(v)
}

/// The values of all variables; every row must hold.
fn assignment(c: &Circuit, statement: &[u8], witness: &[u8]) -> Result<Zeroizing<Vec<Fr>>> {
    let mut z = Zeroizing::new(vec![Fr::ONE]);
    z.extend(public(c, statement)?);
    z.extend(all::<Vec<Fr>>(witness)?);
    if z.len() != c.1 as usize
        || !c
            .2
            .iter()
            .all(|(a, b, o)| dot(a, &z) * dot(b, &z) == dot(o, &z))
    {
        return Err(Error::InvalidInput(
            "the witness does not satisfy the circuit",
        ));
    }
    Ok(z)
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

/// A polynomial with negative powers: the lowest exponent, the coefficients.
type Laurent = (i64, Vec<Fr>);

/// For the exponents -D to D (without 0 in the second list): powers of x in G1, the same times alpha; in G2 h, h^alpha,
/// h^(alpha x) and h^(x^(n - D)).
type Setup = (Vec<P1>, Vec<P1>, (P2, P2, P2, P2), Circuit);

/// The gates: one for every row, then one for every variable, whose left side is the variable.
fn count(c: &Circuit) -> usize {
    c.2.len() + c.1 as usize
}

/// Largest exponent of the setup.
fn most(n: usize) -> i64 {
    4 * n as i64 + 8
}

fn load(setup: &[u8]) -> Result<Setup> {
    let s: Setup = all(setup)?;
    let d = most(count(&circuit(&enc(&s.3))?)) as usize;
    if s.0.len() != 2 * d + 1 || s.1.len() != 2 * d + 1 {
        return Err(Error::InvalidInput("bad setup"));
    }
    Ok(s)
}

fn power(x: Fr, i: i64) -> Fr {
    let p = x.pow([i.unsigned_abs()]);
    if i < 0 {
        p.inverse().unwrap_or(Fr::ZERO)
    } else {
        p
    }
}

fn value(f: &Laurent, x: Fr) -> Fr {
    f.1.iter().rev().fold(Fr::ZERO, |v, c| v * x + c) * power(x, f.0)
}

fn times(a: &Laurent, b: &Laurent) -> Laurent {
    use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial};
    let [p, q] = [a, b].map(|f| DensePolynomial::from_coefficients_slice(&f.1));
    (a.0 + b.0, (&p * &q).coeffs)
}

/// The commitment g^(alpha x^(D - max) f(x)): it shows that no exponent is above `max` and that there is no constant.
fn commit(s: &Setup, f: &Laurent, max: i64) -> P1 {
    let d = (s.1.len() / 2) as i64;
    let at = (f.0 + d - max + d) as usize;
    s.1[at..].iter().zip(&f.1).map(|(p, c)| *p * c).sum()
}

/// f(z), and the witness g^((f(x) - f(z)) / (x - z)).
fn open_at(s: &Setup, f: &Laurent, z: Fr) -> (Fr, P1) {
    let y = value(f, z);
    let mut c = f.1.clone();
    // the constant is at place -low; the polynomial may start or end before it
    let (low, high) = (f.0.min(0), (f.0 + f.1.len() as i64).max(1));
    let mut all = vec![Fr::ZERO; (f.0 - low) as usize];
    all.append(&mut c);
    all.resize((high - low) as usize, Fr::ZERO);
    all[-low as usize] -= y;
    let mut r = Fr::ZERO;
    for c in all.iter_mut().rev() {
        (*c, r) = (r, r * z + *c);
    }
    let at = (low + (s.0.len() / 2) as i64) as usize;
    (y, s.0[at..].iter().zip(&all).map(|(p, c)| *p * c).sum())
}

fn opens(s: &Setup, com: &P1, z: Fr, (y, w): &(Fr, P1), bounded: bool) -> bool {
    let (h, a, ax, x) = &s.2;
    let left = e(w, ax) + e(&(s.0[s.0.len() / 2] * y - *w * z), a);
    left == e(com, if bounded { x } else { h })
}

/// s(X, y) and k(y). The linear conditions: every side of a row is its combination of the variables, and the known
/// variables have their values.
fn linear(c: &Circuit, known: &[Fr], y: Fr) -> (Laurent, Fr) {
    let (n, m) = (count(c), c.2.len());
    // coefficients for the left, right and output side of all gates
    let mut s = [vec![Fr::ZERO; n], vec![Fr::ZERO; n], vec![Fr::ZERO; n]];
    let (mut p, mut k) = (y.pow([n as u64 + 1]), Fr::ZERO);
    for (j, r) in c.2.iter().enumerate() {
        for (side, l) in [&r.0, &r.1, &r.2].into_iter().enumerate() {
            s[side][j] += p;
            l.iter().for_each(|(i, v)| s[0][m + *i as usize] -= p * v);
            p *= y;
        }
    }
    for (i, x) in known.iter().enumerate() {
        s[0][m + i] += p;
        k += p * x;
        p *= y;
    }
    for (i, w) in s[2].iter_mut().enumerate() {
        let i = i as i64 + 1;
        *w -= power(y, i) + power(y, -i);
    }
    let mut f: Vec<Fr> = s[0].iter().rev().copied().collect();
    f.push(Fr::ZERO);
    f.extend(&s[1]);
    f.extend(&s[2]);
    ((-(n as i64), f), k)
}

/// Commitments to r(X, 1) and t(X, y); openings of r at z and z y, of t at z.
type Proof = ((P1, P1), (Fr, P1), (Fr, P1), (Fr, P1));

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
    let c = circuit(params)?;
    let n = count(&c);
    let (x, alpha, d) = (draw(rng)?, draw(rng)?, most(n));
    let mut now = power(x, -d);
    let (mut one, mut two) = (Vec::new(), Vec::new());
    for i in -d..=d {
        let p = P1::generator() * now;
        one.push(p);
        two.push(if i == 0 { P1::default() } else { p * alpha });
        now *= x;
    }
    let h = P2::generator();
    let s: Setup = (
        one,
        two,
        (h, h * alpha, h * (alpha * x), h * power(x, n as i64 - d)),
        c,
    );
    Ok(enc(&s).to_vec())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let s = load(setup)?;
    let c = &s.3;
    let z = assignment(c, statement, witness)?;
    let n = count(c);
    let mut a: Vec<Fr> = c.2.iter().map(|r| dot(&r.0, &z)).collect();
    a.extend_from_slice(&z);
    let side = |f: fn(&(Lc, Lc, Lc)) -> &Lc| {
        let mut v: Vec<Fr> = c.2.iter().map(|r| dot(f(r), &z)).collect();
        v.resize(n, Fr::ZERO);
        v.reverse();
        v
    };
    // four random coefficients below, then the outputs, the right sides, nothing at 0, the left sides
    let mut f = (0..4).map(|_| draw(rng)).collect::<Result<Vec<_>>>()?;
    f.extend(side(|r| &r.2));
    f.extend(side(|r| &r.1));
    f.push(Fr::ZERO);
    f.extend(a);
    let low = -(2 * n as i64 + 4);
    let r: Laurent = (low, f);
    let mut ch = Channel::new(&[setup, statement]);
    let first = commit(&s, &r, n as i64);
    ch.absorb(&first);
    let y = ch.challenge();
    let (lines, k) = linear(c, &z[..=c.0 as usize], y);
    let mut both = Vec::new();
    let mut p = power(y, low);
    for v in &r.1 {
        both.push(*v * p);
        p *= y;
    }
    both.resize((2 * n as i64 - low + 1) as usize, Fr::ZERO);
    let skip = (lines.0 - low) as usize;
    both[skip..]
        .iter_mut()
        .zip(&lines.1)
        .for_each(|(b, l)| *b += l);
    let mut t = times(&r, &(low, both));
    t.1[-t.0 as usize] -= k;
    let second = commit(&s, &t, (s.1.len() / 2) as i64);
    ch.absorb(&second);
    let at = ch.challenge();
    let proof: Proof = (
        (first, second),
        open_at(&s, &r, at),
        open_at(&s, &r, at * y),
        open_at(&s, &t, at),
    );
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let s = load(setup)?;
    let x = public(&s.3, statement)?;
    let ((first, second), a, b, t): Proof = all(proof)?;
    let mut ch = Channel::new(&[setup, statement]);
    ch.absorb(&first);
    let y = ch.challenge();
    ch.absorb(&second);
    let at = ch.challenge();
    let mut known = vec![Fr::ONE];
    known.extend(x);
    let (lines, k) = linear(&s.3, &known, y);
    let holds = t.0 == a.0 * (b.0 + value(&lines, at)) - k;
    let first = opens(&s, &first, at, &a, true) && opens(&s, &first, at * y, &b, true);
    Ok(holds && first && opens(&s, &second, at, &t, false))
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
