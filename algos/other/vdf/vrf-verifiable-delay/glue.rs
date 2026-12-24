//! Wesolowski verifiable delay function in the class group of a 1024-bit discriminant. The steps and the encodings
//! follow Chia-Network/chiavdf commit 053392a04beb, src/verifier.h, src/proof_common.h, src/bqfc.c; the big-number
//! arithmetic is the crate named in algo.toml. The challenge is the seed of the discriminant, the input is the form (2,
//! 1), output and proof are encoded forms of 100 bytes. A proof is one segment. Not constant time.
//!
//! As in chiavdf the seed is a counter that goes up to the next prime: challenges a few steps apart (as numbers) can have
//! the same discriminant, and then the same output. Use a hash value as the challenge, never a counter or raw text.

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
/// Bytes of an encoded form.
const FORM: usize = 100;

/// The first prime of the counter-mode expansion of `seed` with the given bits forced to one.
fn hash_prime(seed: &[u8], bits: usize, ones: &[usize]) -> BigUint {
    let mut s = seed.to_vec();
    loop {
        let mut b = Vec::with_capacity(bits / 8 + 32);
        while b.len() * 8 < bits {
            for x in s.iter_mut().rev() {
                *x = x.wrapping_add(1);
                if *x != 0 {
                    break;
                }
            }
            b.extend_from_slice(&Sha256::digest(&s));
        }
        let mut p = BigUint::from_bytes_be(&b[..bits / 8]);
        for i in ones {
            p |= BigUint::one() << *i;
        }
        if probably_prime(&p, 25) {
            return p;
        }
    }
}

fn discriminant(challenge: &[u8]) -> Result<BigInt> {
    if challenge.is_empty() {
        return Err(Error::InvalidInput("the challenge is empty"));
    }
    Ok(BigInt::from_biguint(
        Sign::Minus,
        hash_prime(challenge, BITS, &[0, 1, 2, BITS - 1]),
    ))
}

/// The compressed encoding of a reduced form.
fn encode(f: &Form) -> Vec<u8> {
    let mut o = vec![0u8; FORM];
    if f.b.is_one() && f.a <= BigInt::from(2) {
        o[0] = if f.a.is_one() { 4 } else { 8 };
        return o;
    }
    let zero = BigInt::zero;
    let (mut a, mut t, mut g, mut b0, mut negative) = (f.a.clone(), zero(), zero(), zero(), false);
    if f.a != f.b {
        negative = f.b.is_negative();
        let stop = f.a.sqrt();
        let (mut r2, mut r1, mut c2, mut c1) = (f.a.clone(), f.b.abs(), zero(), BigInt::from(-1));
        while !r1.is_zero() && r1 > stop {
            let (q, r) = r2.div_rem(&r1);
            let c = c2 - q * &c1;
            (r2, r1, c2, c1) = (r1, r, c1, c);
        }
        t = -c1;
        g = f.a.gcd(&t);
        if !g.is_one() {
            a = &f.a / &g;
            t /= &g;
            b0 = f.b.abs() / &a;
        }
    }
    let gs = g.bits().max(1).div_ceil(8) - 1;
    o[0] = u8::from(negative) | u8::from(t.is_negative()) << 1;
    o[1] = gs as u8;
    let mut at = 2;
    for (v, n) in [
        (&a, BITS / 16 - gs),
        (&t, BITS / 32 - gs),
        (&g, gs + 1),
        (&b0, gs + 1),
    ] {
        let b = v.to_bytes_le().1;
        o[at..at + b.len()].copy_from_slice(&b);
        at += n;
    }
    o
}

/// Decodes a form; None unless it is the canonical encoding of a reduced form of discriminant `d`.
fn decode(s: &[u8], d: &BigInt) -> Option<Form> {
    let f = match s[0] {
        4 => Form::identity(d),
        8 => Form::generator(d),
        0..=3 => {
            let gs = usize::from(s[1]);
            if gs >= BITS / 32 {
                return None;
            }
            let mut at = 2;
            let [a, t, g, b0] = [BITS / 16 - gs, BITS / 32 - gs, gs + 1, gs + 1].map(|n| {
                at += n;
                BigInt::from_bytes_le(Sign::Plus, &s[at - n..at])
            });
            if a.is_zero() {
                return None;
            }
            let (fa, mut fb) = if t.is_zero() {
                (a.clone(), a)
            } else {
                let t = if s[0] & 2 != 0 { -t } else { t };
                let (one, i) = half_gcd(&t, &a);
                let square = (&t * &t * d).mod_floor(&a);
                let root = square.sqrt();
                if !one.is_one() || &root * &root != square {
                    return None;
                }
                (
                    (&a * g.max(BigInt::one())),
                    (root * i).mod_floor(&a) + a * b0,
                )
            };
            if s[0] & 1 != 0 {
                fb = -fb;
            }
            Form::from_ab(fa, fb, d)?
        }
        _ => return None,
    };
    (f.reduced() && encode(&f) == s).then_some(f)
}

/// The Fiat-Shamir prime of 264 bits.
fn challenge_prime(x: &Form, y: &Form) -> BigUint {
    hash_prime(&[encode(x), encode(y)].concat(), 264, &[0, 263])
}

struct Alg {
    max_t: u64,
}

impl Vdf for Alg {
    fn max_t(&self) -> u64 {
        self.max_t
    }

    fn eval(&self, challenge: &[u8], t: u64) -> Result<(Vec<u8>, Vec<u8>)> {
        if t == 0 || t > self.max_t {
            return Err(Error::ParamOutOfRange("t"));
        }
        let d = discriminant(challenge)?;
        let x = Form::generator(&d);
        let mut y = x.clone();
        for _ in 0..t {
            y = y.mul(&y);
        }
        // x^(2^t / l) by long division
        let l = challenge_prime(&x, &y);
        let (mut p, mut r) = (Form::identity(&d), BigUint::one());
        for _ in 0..t {
            p = p.mul(&p);
            r <<= 1;
            if r >= l {
                r -= &l;
                p = p.mul(&x);
            }
        }
        Ok((encode(&y), encode(&p)))
    }

    fn verify(&self, challenge: &[u8], t: u64, output: &[u8], proof: &[u8]) -> Result<bool> {
        if t == 0 || t > self.max_t {
            return Err(Error::ParamOutOfRange("t"));
        }
        check_len("output", output.len(), FORM, FORM)?;
        check_len("proof", proof.len(), FORM, FORM)?;
        let d = discriminant(challenge)?;
        let (Some(y), Some(p)) = (decode(output, &d), decode(proof, &d)) else {
            return Ok(false);
        };
        let x = Form::generator(&d);
        let l = challenge_prime(&x, &y);
        let r = BigUint::from(2u8).modpow(&BigUint::from(t), &l);
        Ok(p.pow(&l, &d).mul(&x.pow(&r, &d)) == y)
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

    /// The property described at the top: no prime lies between these two seeds, so they share a discriminant.
    #[test]
    fn close_challenges_can_collide() {
        let [a, b, c] =
            [b"challengE", b"challenge", b"Challenge"].map(|c| discriminant(c).unwrap());
        assert_eq!(a, b);
        assert_ne!(b, c);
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
}
