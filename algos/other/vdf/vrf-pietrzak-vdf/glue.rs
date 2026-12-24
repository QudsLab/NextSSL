//! Pietrzak verifiable delay function in the class group of a 1024-bit discriminant. The steps and the encodings follow
//! poanetwork/vdf commit 719925d8a33c, vdf/src/proof_pietrzak.rs and create_discriminant.rs; the big-number arithmetic
//! is the crate named in algo.toml. The challenge is the seed of the discriminant, the input is the form (2, 1), the
//! output is an encoded form of 130 bytes and the proof one such form for each halving. The delay is an even number
//! from 66 on. Not constant time.

use nextssl_core::{check_len, Error, Params, Result, Vdf};
use num_bigint_dig::{prime::probably_prime, BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Signed, Zero};
use sha2::{Digest, Sha256};

/// A binary quadratic form (a, b, c), kept reduced.
#[derive(Clone, PartialEq)]
struct Form {
    a: BigInt,
    b: BigInt,
    c: BigInt,
}

/// (g, u) with u * a = g mod b and g = gcd(a, b); a may be negative.
fn half_gcd(a: &BigInt, b: &BigInt) -> (BigInt, BigInt) {
    let (mut r0, mut r1) = (b.clone(), a.mod_floor(b));
    let (mut u0, mut u1) = (BigInt::zero(), BigInt::one());
    while !r1.is_zero() {
        let (q, r) = r0.div_rem(&r1);
        let u = u0 - &q * &u1;
        (r0, r1, u0, u1) = (r1, r, u1, u);
    }
    (r0, u0)
}

impl Form {
    /// The form with the given a and b; None when no such form has the discriminant `d`.
    fn from_ab(a: BigInt, b: BigInt, d: &BigInt) -> Option<Self> {
        if !a.is_positive() {
            return None;
        }
        let (c, r) = (&b * &b - d).div_rem(&(&a << 2));
        r.is_zero().then_some(Self { a, b, c })
    }

    /// The group element 2.
    fn generator(d: &BigInt) -> Self {
        let c: BigInt = (BigInt::one() - d) >> 3;
        Self {
            a: BigInt::from(2),
            b: BigInt::one(),
            c,
        }
    }

    fn identity(d: &BigInt) -> Self {
        let c: BigInt = (BigInt::one() - d) >> 2;
        Self {
            a: BigInt::one(),
            b: BigInt::one(),
            c,
        }
    }

    fn reduced(&self) -> bool {
        let b = self.b.abs();
        b <= self.a
            && self.a <= self.c
            && !(self.b.is_negative() && (b == self.a || self.a == self.c))
    }

    fn reduce(mut self) -> Self {
        loop {
            // b into (-a, a]
            let q = (&self.b + &self.a - 1u8).div_floor(&(&self.a << 1));
            if !q.is_zero() {
                let qa = &q * &self.a;
                self.c += &q * (&qa - &self.b);
                self.b -= qa << 1;
            }
            if self.a > self.c || (self.a == self.c && self.b.is_negative()) {
                core::mem::swap(&mut self.a, &mut self.c);
                self.b = -self.b;
            } else {
                return self;
            }
        }
    }

    /// Composition (Cohen, A course in computational algebraic number theory, algorithm 5.4.7).
    fn mul(&self, other: &Self) -> Self {
        let (f, g) = if self.a <= other.a {
            (self, other)
        } else {
            (other, self)
        };
        let s: BigInt = (&f.b + &g.b) >> 1;
        let n = &g.b - &s;
        // y1 * g.a = e mod f.a
        let (e, y1) = half_gcd(&g.a, &f.a);
        // x2 * s + y * e = d
        let (d, x2) = half_gcd(&s, &e);
        let y2 = (&s * &x2 - &d) / &e;
        let (v1, v2) = (&f.a / &d, &g.a / &d);
        let r = (y1 * y2 * n - x2 * &g.c).mod_floor(&v1);
        let v2r = &v2 * &r;
        let c = (&g.c * &d + r * (&g.b + &v2r)) / &v1;
        Self {
            b: &g.b + (v2r << 1),
            a: v1 * v2,
            c,
        }
        .reduce()
    }

    fn pow(&self, e: &BigUint, d: &BigInt) -> Self {
        let mut r = Self::identity(d);
        for i in (0..e.bits()).rev() {
            r = r.mul(&r);
            if (e >> i).is_odd() {
                r = r.mul(self);
            }
        }
        r
    }
}

/// Bits of the discriminant.
const BITS: usize = 1024;
/// Bytes of each coefficient of an encoded form.
const HALF: usize = (BITS + 16) >> 4;
const FORM: usize = 2 * HALF;
/// The modulus 8 * 3 * 5 * 7 * 11 * 13 that every discriminant is prime to.
const M: u32 = 120_120;
/// The verifier squares at most this many halvings from the end of the chain by itself.
const DELTA: usize = 8;

/// The smallest prime from a seeded start on that is 7 mod 8 and prime to M, negated.
fn discriminant(challenge: &[u8]) -> BigInt {
    let mut b = Vec::with_capacity(BITS / 8 + 34);
    for i in 0u16.. {
        if b.len() >= BITS / 8 + 2 {
            break;
        }
        b.extend_from_slice(
            &Sha256::new_with_prefix(challenge)
                .chain_update(i.to_be_bytes())
                .finalize(),
        );
    }
    let good = |r: &u32| [3, 5, 7, 11, 13].iter().all(|p| r % p != 0);
    let residues: Vec<u32> = (7..M).step_by(8).filter(good).collect();
    let pick = usize::from(u16::from_be_bytes([b[BITS / 8], b[BITS / 8 + 1]]));
    let mut n = BigUint::from_bytes_be(&b[..BITS / 8]) | BigUint::one() << (BITS - 1);
    n = &n - &n % M + residues[pick % residues.len()];
    while !probably_prime(&n, 25) {
        n += M;
    }
    BigInt::from_biguint(Sign::Minus, n)
}

/// a and b as signed big-endian numbers of 65 bytes.
fn encode(f: &Form) -> Vec<u8> {
    let mut o = Vec::with_capacity(FORM);
    for v in [&f.a, &f.b] {
        let b = v.to_signed_bytes_be();
        o.resize(
            o.len() + HALF - b.len(),
            if v.is_negative() { 0xFF } else { 0 },
        );
        o.extend_from_slice(&b);
    }
    o
}

fn decode(s: &[u8], d: &BigInt) -> Option<Form> {
    let [a, b] = [&s[..HALF], &s[HALF..]].map(BigInt::from_signed_bytes_be);
    Form::from_ab(a, b, d).filter(Form::reduced)
}

/// Halves a delay; an odd half is made even by one more squaring.
fn halve(t: u64) -> u64 {
    let h = t >> 1;
    h + (h & 1)
}

/// The delay at which the halving stops.
fn last_delay(t: u64) -> u64 {
    let mut chain = vec![t];
    let mut t = t;
    while t != 2 {
        t = halve(t);
        chain.push(t);
    }
    chain.push(1);
    chain[chain.len() - DELTA]
}

/// The challenge of 128 bits of one round.
fn challenge(ends: &[u8], mu: &[u8]) -> BigUint {
    BigUint::from_bytes_be(&Sha256::new_with_prefix(ends).chain_update(mu).finalize()[..16])
}

fn square(mut x: Form, n: u64) -> Form {
    for _ in 0..n {
        x = x.mul(&x);
    }
    x
}

impl Alg {
    fn check(&self, t: u64) -> Result<()> {
        if t < 66 || t % 2 != 0 || t > self.max_t {
            return Err(Error::ParamOutOfRange("t"));
        }
        Ok(())
    }
}

struct Alg {
    max_t: u64,
}

impl Vdf for Alg {
    fn max_t(&self) -> u64 {
        self.max_t
    }

    fn eval(&self, challenge_: &[u8], t: u64) -> Result<(Vec<u8>, Vec<u8>)> {
        self.check(t)?;
        let d = discriminant(challenge_);
        let mut x = Form::generator(&d);
        let mut y = square(x.clone(), t);
        let out = encode(&y);
        let ends = [encode(&x), out.clone()].concat();
        let (mut proof, mut left, stop) = (Vec::new(), t, last_delay(t));
        while left != stop {
            let mu = square(x.clone(), left / 2);
            let m = encode(&mu);
            let r = challenge(&ends, &m);
            proof.extend_from_slice(&m);
            x = x.pow(&r, &d).mul(&mu);
            y = mu.pow(&r, &d).mul(&y);
            if left / 2 % 2 != 0 {
                y = y.mul(&y);
            }
            left = halve(left);
        }
        Ok((out, proof))
    }

    fn verify(&self, challenge_: &[u8], t: u64, output: &[u8], proof: &[u8]) -> Result<bool> {
        self.check(t)?;
        check_len("output", output.len(), FORM, FORM)?;
        let (mut left, stop, mut rounds) = (t, last_delay(t), 0);
        while left != stop {
            left = halve(left);
            rounds += 1;
        }
        check_len("proof", proof.len(), FORM * rounds, FORM * rounds)?;
        let d = discriminant(challenge_);
        let mut x = Form::generator(&d);
        let Some(mut y) = decode(output, &d) else {
            return Ok(false);
        };
        let ends = [encode(&x), output.to_vec()].concat();
        left = t;
        for m in proof.chunks(FORM) {
            let Some(mu) = decode(m, &d) else {
                return Ok(false);
            };
            let r = challenge(&ends, m);
            x = x.pow(&r, &d).mul(&mu);
            y = mu.pow(&r, &d).mul(&y);
            if left / 2 % 2 != 0 {
                y = y.mul(&y);
            }
            left = halve(left);
        }
        Ok(square(x, stop) == y)
    }
}

/// Registry constructor. Param: `max_t` (u64, default 2^40), the largest delay.
pub fn new(params: &Params) -> Result<Box<dyn Vdf>> {
    match params.opt_u64("max_t")?.unwrap_or(1 << 40) {
        t if t == 0 || t > 1 << 62 => Err(Error::ParamOutOfRange("max_t")),
        max_t => Ok(Box::new(Alg { max_t })),
    }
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

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = new(&Params::new()).unwrap();
        for k in j["vectors"].as_array().unwrap() {
            let [c, out, proof] = ["challenge_hex", "out_hex", "proof_hex"].map(|n| unhex(&k[n]));
            let t = k["t"].as_u64().unwrap();
            assert!(v.verify(&c, t, &out, &proof).unwrap(), "{}", k["id"]);
            assert!(
                !v.verify(&c, t + 2, &out, &proof).unwrap_or(false),
                "{}",
                k["id"]
            );
            for i in [0, 5, proof.len() / 2]
                .into_iter()
                .filter(|_| !proof.is_empty())
            {
                let mut bad = proof.clone();
                bad[i] ^= 1;
                assert!(
                    !v.verify(&c, t, &out, &bad).unwrap_or(false),
                    "{} byte {i}",
                    k["id"]
                );
            }
            if t <= 200 {
                assert_eq!(v.eval(&c, t).unwrap(), (out, proof), "{}", k["id"]);
            }
        }
    }

    #[test]
    fn upstream_discriminant() {
        let d = "-112084717443890964296630631725167420667316836131914185144761743837816825098824273949638527430813476786932415236145329422682958682310811828192140542200803233457504073426238843426178098794592117225058677336074005099949757067786815439982423354682038602405861714139714858603829016409314686266660248501773529803183";
        assert_eq!(discriminant(&[0xAA]).to_string(), d);
    }
}
