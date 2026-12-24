//! Simulation-extractable zk-SNARK of Groth and Maller (GM17) over BLS12-381. The scheme steps follow arkworks-rs/gm17
//! commit 2e9953f31975, src/r1cs_to_sap.rs, src/generator.rs, src/prover.rs and src/verifier.rs; the big-number or
//! group arithmetic is the crate named in algo.toml. Parameters: a rank-1 constraint system (public inputs, variables,
//! rows of linear combinations), or nothing for x^3 + x + 5 = y. Statement: the public inputs. Witness: the private
//! values. The toxic waste of the setup is dropped; whoever knows it can forge.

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

/// alpha in G1 and beta in G2, gamma in both groups, the points of the public inputs.
type Vk = ((P1, P2), (P1, P2), Vec<P1>);
/// The program at the secret point: a in both groups, the private part of c and the cross terms, the blinding points, h.
type Pk = (
    (Vec<P1>, Vec<P2>),
    (Vec<P1>, Vec<P1>),
    (P1, P2, P1, P1),
    Vec<P1>,
);
type Proof = (P1, P2, P1);

/// Rows of the square arithmetic program.
fn rows(c: &Circuit) -> usize {
    2 * c.2.len() + 2 * c.0 as usize + 1
}

/// The polynomials a and c of every variable at `t`, and the vanishing polynomial at `t`.
fn columns(c: &Circuit, t: Fr) -> Result<(Vec<[Fr; 2]>, Fr)> {
    let d = domain(rows(c))?;
    let u = d.evaluate_all_lagrange_coefficients(t);
    let (vars, public, m) = (c.1 as usize, c.0 as usize, c.2.len());
    let mut o = vec![[Fr::ZERO; 2]; vars + m + public];
    let four = Fr::from(4u64);
    for (i, r) in c.2.iter().enumerate() {
        let (plus, minus) = (u[2 * i] + u[2 * i + 1], u[2 * i] - u[2 * i + 1]);
        r.0.iter().for_each(|(j, v)| o[*j as usize][0] += plus * v);
        r.1.iter().for_each(|(j, v)| o[*j as usize][0] += minus * v);
        r.2.iter()
            .for_each(|(j, v)| o[*j as usize][1] += u[2 * i] * four * v);
        o[vars + i][1] += plus;
    }
    o[0][0] += u[2 * m];
    o[0][1] += u[2 * m];
    for i in 1..=public {
        let (p, q) = (u[2 * m + 2 * i - 1], u[2 * m + 2 * i]);
        o[i][0] += p + q;
        o[0][0] += p - q;
        o[i][1] += p * four;
        o[vars + m + i - 1][1] += p + q;
    }
    Ok((o, d.evaluate_vanishing_polynomial(t)))
}

/// Extends the values by those of the squares; returns the coefficients of (a^2 - c) / z for the blinded polynomials.
fn quotient(c: &Circuit, z: &mut Vec<Fr>, blind: [Fr; 2]) -> Result<Vec<Fr>> {
    let d = domain(rows(c))?;
    let public = c.0 as usize;
    let (mut a, mut o, mut more) = (Vec::new(), Vec::new(), Vec::new());
    let mut put = |x: Fr, y: Fr, z: Fr| {
        let s = (x - y).square();
        a.extend([x + y, x - y]);
        o.extend([z * Fr::from(4u64) + s, s]);
        more.push(s);
    };
    c.2.iter()
        .for_each(|r| put(dot(&r.0, z), dot(&r.1, z), dot(&r.2, z)));
    z[1..=public].iter().for_each(|x| put(*x, Fr::ONE, *x));
    // the row of the constant stands between the two parts
    a.insert(2 * c.2.len(), Fr::ONE);
    o.insert(2 * c.2.len(), Fr::ONE);
    z.extend(more);
    let a = blinded(&d, a, blind[0]);
    Ok((&(&a * &a) - &blinded(&d, o, blind[1]))
        .divide_by_vanishing_poly(d)
        .0
        .coeffs)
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

fn draw(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Fr::from_le_bytes_mod_order(&b[..]))
}

fn setup(params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let c = circuit(params)?;
    let [t, alpha, beta, gamma] = [draw(rng)?, draw(rng)?, draw(rng)?, draw(rng)?];
    let (o, zt) = columns(&c, t)?;
    let n = c.0 as usize + 1;
    let (ab, g2) = (alpha + beta, gamma.square());
    let (g, h) = (P1::generator(), P2::generator());
    let vk: Vk = (
        (g * alpha, h * beta),
        (g * gamma, h * gamma),
        lift(o[..n].iter().map(|x| x[1] * gamma + x[0] * ab)),
    );
    let mut p = g2 * zt;
    let mut powers = Vec::new();
    for _ in 0..=domain(rows(&c))?.size() {
        powers.push(p);
        p *= t;
    }
    let pk: Pk = (
        (
            lift(o.iter().map(|x| x[0] * gamma)),
            lift(o.iter().map(|x| x[0] * gamma)),
        ),
        (
            lift(o[n..].iter().map(|x| x[1] * g2 + x[0] * ab * gamma)),
            lift(o.iter().map(|x| x[0].double() * g2 * zt)),
        ),
        (
            g * (gamma * zt),
            h * (gamma * zt),
            g * (ab * gamma * zt),
            g * (g2 * zt * zt),
        ),
        lift(powers),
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
    let (d1, d2, r) = (draw(rng)?, draw(rng)?, draw(rng)?);
    let mut h = quotient(&c, &mut z, [d1, d2])?;
    h[0] += d2;
    let (gz, hz, mixed, square) = &pk.2;
    let a = sum(&pk.0 .0, &z) + *gz * (d1 + r);
    let b = sum(&pk.0 .1, &z) + *hz * (d1 + r);
    let o = sum(&pk.1 .0, &z[c.0 as usize + 1..])
        + sum(&pk.1 .1, &z) * r
        + sum(&pk.3, &h)
        + *square * (r.square() + (r * d1).double())
        + *mixed * (r + d1);
    let proof: Proof = (a, b, o);
    Ok(enc(&proof).to_vec())
}

fn verify(setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
    let mut b = setup;
    let (vk, _): (Vk, Pk) = dec(&mut b)?;
    let x = public(&circuit(b)?, statement)?;
    let p: Proof = all(proof)?;
    if vk.2.len() != x.len() + 1 {
        return Err(Error::InvalidInput("bad setup"));
    }
    let ((alpha, beta), (g, h)) = (&vk.0, &vk.1);
    let io = vk.2[0] + sum(&vk.2[1..], &x);
    let first =
        e(&(p.0 + alpha), &(p.1 + beta)) == e(alpha, beta) + e(&io, h) + e(&p.2, &P2::generator());
    Ok(first && e(&p.0, h) == e(g, &p.1))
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
