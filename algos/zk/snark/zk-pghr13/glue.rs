//! Pinocchio zk-SNARK of Parno, Gentry, Howell and Raykova over BLS12-381. The scheme steps follow the paper, protocol
//! 2 with the zero-knowledge variant of section 3.3 (asymmetric pairing), with the queries of scipr-lab/libsnark commit
//! 27993768f4d2, r1cs_ppzksnark.tcc; the big-number or group arithmetic is the crate named in algo.toml. Parameters: a
//! rank-1 constraint system (public inputs, variables, rows of linear combinations), or nothing for x^3 + x + 5 = y.
//! Statement: the public inputs. Witness: the private values. The toxic waste of the setup is dropped; whoever knows it
//! can forge.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_poly::{
    univariate::DensePolynomial, DenseUVPolynomial, EvaluationDomain, Evaluations,
    Radix2EvaluationDomain,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

/// A linear combination: variables with coefficients. Variable 0 is the constant one, then come the public inputs.
type Lc = Vec<(u32, Fr)>;
/// Public inputs, all variables (with the constant), rows a * b = c.
type Circuit = (u32, u32, Vec<(Lc, Lc, Lc)>);
type Domain = Radix2EvaluationDomain<Fr>;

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

fn domain(n: usize) -> Result<Domain> {
    Domain::new(n).ok_or(Error::InvalidInput("the circuit is too large"))
}

/// Sum of the points times the scalars.
fn sum<G: PrimeGroup<ScalarField = Fr>>(points: &[G], z: &[Fr]) -> G {
    points.iter().zip(z).map(|(p, z)| *p * z).sum()
}

/// The generator times every scalar.
fn lift<G: PrimeGroup<ScalarField = Fr>>(v: impl IntoIterator<Item = Fr>) -> Vec<G> {
    let g = G::generator();
    v.into_iter().map(|x| g * x).collect()
}

/// The polynomial through the values, plus `d` times the vanishing polynomial.
fn blinded(domain: &Domain, values: Vec<Fr>, d: Fr) -> DensePolynomial<Fr> {
    let mut p = Evaluations::from_vec_and_domain(values, *domain)
        .interpolate()
        .coeffs;
    p.resize(domain.size() + 1, Fr::ZERO);
    p[0] -= d;
    p[domain.size()] += d;
    DensePolynomial::from_coefficients_vec(p)
}

const LINKED: bool = false;

/// Rows of the quadratic program: with `LINKED` one more for the constant and each public input.
fn rows(c: &Circuit) -> usize {
    c.2.len() + if LINKED { c.0 as usize + 1 } else { 0 }
}

/// The polynomials a, b and c of every variable at `t`, and the vanishing polynomial at `t`.
fn columns(c: &Circuit, t: Fr) -> Result<(Vec<[Fr; 3]>, Fr)> {
    let d = domain(rows(c))?;
    let u = d.evaluate_all_lagrange_coefficients(t);
    let mut o = vec![[Fr::ZERO; 3]; c.1 as usize];
    for (r, u) in c.2.iter().zip(&u) {
        for (k, l) in [&r.0, &r.1, &r.2].into_iter().enumerate() {
            l.iter().for_each(|(i, c)| o[*i as usize][k] += *u * c);
        }
    }
    if LINKED {
        o.iter_mut()
            .zip(&u[c.2.len()..])
            .take(c.0 as usize + 1)
            .for_each(|(o, u)| o[0] += u);
    }
    Ok((o, d.evaluate_vanishing_polynomial(t)))
}

/// Coefficients of (a * b - c) / z for the blinded polynomials.
fn quotient(c: &Circuit, z: &[Fr], blind: [Fr; 3]) -> Result<Vec<Fr>> {
    let d = domain(rows(c))?;
    let mut v = [Vec::new(), Vec::new(), Vec::new()];
    for r in &c.2 {
        [&r.0, &r.1, &r.2]
            .iter()
            .zip(&mut v)
            .for_each(|(l, v)| v.push(dot(l, z)));
    }
    if LINKED {
        v[0].extend_from_slice(&z[..=c.0 as usize]);
    }
    let [a, b, o] = v;
    let ab = &blinded(&d, a, blind[0]) * &blinded(&d, b, blind[1]);
    let (h, _) = (&ab - &blinded(&d, o, blind[2])).divide_by_vanishing_poly(d);
    Ok(h.coeffs)
}

/// The powers 1, t, t^2, ...
fn powers(t: Fr, n: usize) -> impl Iterator<Item = Fr> {
    core::iter::successors(Some(Fr::ONE), move |p| Some(*p * t)).take(n)
}

/// The points of the public inputs for v, w and y.
type Io = (Vec<P1>, Vec<P2>, Vec<P1>);
/// The knowledge points of v, w, y; gamma; gamma * beta in both groups; ry * t; public inputs.
type Vk = ((P2, P1, P2), P2, (P1, P2), P2, Io);
/// Pairs of queries for v, w and y, then the powers and the consistency query. The last three entries are for blinding.
type Pk = (
    (Vec<P1>, Vec<P1>),
    (Vec<P2>, Vec<P1>),
    (Vec<P1>, Vec<P1>),
    Vec<P1>,
    Vec<P1>,
);
type Proof = ((P1, P1), (P2, P1), (P1, P1), P1, P1);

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

fn draw(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Fr::from_le_bytes_mod_order(&b[..]))
}

fn setup(params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let c = circuit(params)?;
    let (t, rv, rw) = (draw(rng)?, draw(rng)?, draw(rng)?);
    let (av, aw, ay, beta, gamma) = (draw(rng)?, draw(rng)?, draw(rng)?, draw(rng)?, draw(rng)?);
    let ry = rv * rw;
    let (o, zt) = columns(&c, t)?;
    let (io, mid) = o.split_at(c.0 as usize + 1);
    let mut mid = mid.to_vec();
    mid.extend([
        [zt, Fr::ZERO, Fr::ZERO],
        [Fr::ZERO, zt, Fr::ZERO],
        [Fr::ZERO, Fr::ZERO, zt],
    ]);
    fn col(o: &[[Fr; 3]], k: usize, f: Fr) -> impl Iterator<Item = Fr> + '_ {
        o.iter().map(move |x| x[k] * f)
    }
    let (g, h, gb) = (P1::generator(), P2::generator(), gamma * beta);
    let io: Io = (
        lift(col(io, 0, rv)),
        lift(col(io, 1, rw)),
        lift(col(io, 2, ry)),
    );
    let vk: Vk = (
        (h * av, g * aw, h * ay),
        h * gamma,
        (g * gb, h * gb),
        h * (ry * zt),
        io,
    );
    let pk: Pk = (
        (lift(col(&mid, 0, rv)), lift(col(&mid, 0, rv * av))),
        (lift(col(&mid, 1, rw)), lift(col(&mid, 1, rw * aw))),
        (lift(col(&mid, 2, ry)), lift(col(&mid, 2, ry * ay))),
        lift(powers(t, domain(rows(&c))?.size() + 1)),
        lift(
            mid.iter()
                .map(|x| beta * (rv * x[0] + rw * x[1] + ry * x[2])),
        ),
    );
    Ok([&enc(&(vk, pk))[..], params].concat())
}

fn prove(
    setup: &[u8],
    statement: &[u8],
    witness: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let mut b = setup;
    let (_, pk): (Vk, Pk) = dec(&mut b)?;
    let c = circuit(b)?;
    let mut z = assignment(&c, statement, witness)?;
    let d = [draw(rng)?, draw(rng)?, draw(rng)?];
    let h = quotient(&c, &z, d)?;
    z.extend(d);
    let m = &z[c.0 as usize + 1..];
    let proof: Proof = (
        (sum(&pk.0 .0, m), sum(&pk.0 .1, m)),
        (sum(&pk.1 .0, m), sum(&pk.1 .1, m)),
        (sum(&pk.2 .0, m), sum(&pk.2 .1, m)),
        sum(&pk.3, &h),
        sum(&pk.4, m),
    );
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let mut b = setup;
    let (vk, _): (Vk, Pk) = dec(&mut b)?;
    let mut x = vec![Fr::ONE];
    x.extend(public(&circuit(b)?, statement)?);
    let (v, w, y, h, k): Proof = all(proof)?;
    let io = &vk.4;
    if [io.0.len(), io.1.len(), io.2.len()] != [x.len(); 3] {
        return Err(Error::InvalidInput("bad setup"));
    }
    let g = P2::generator();
    let known = e(&v.0, &vk.0 .0) == e(&v.1, &g)
        && e(&vk.0 .1, &w.0) == e(&w.1, &g)
        && e(&y.0, &vk.0 .2) == e(&y.1, &g);
    let left = e(&(v.0 + sum(&io.0, &x)), &(w.0 + sum(&io.1, &x)));
    let divisible = left == e(&h, &vk.3) + e(&(y.0 + sum(&io.2, &x)), &g);
    let same = e(&k, &vk.1) == e(&(v.0 + y.0), &vk.2 .1) + e(&vk.2 .0, &w.0);
    Ok(known && divisible && same)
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
