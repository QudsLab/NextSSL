//! Boneh-Boyen BB1 identity-based encryption of RFC 5091 over a supersingular curve. The scheme steps follow RFC 5091;
//! the big-number or group arithmetic is the crate named in algo.toml. The public key is P_1, P_3 and v followed by the
//! identity. The parameters are fixed at the 128-bit level of the RFC (1536-bit p, 256-bit q, SHA-256). Not constant
//! time.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use num_bigint_dig::{BigUint, ModInverse};
use sha2::{Digest, Sha256};

/// The field prime p = 12 r q - 1 of 1536 bits.
const P: [u8; 192] = [
    0xAD, 0x4C, 0xCE, 0x4F, 0x64, 0xC2, 0x51, 0xFE, 0x5C, 0x1C, 0x07, 0x28, 0xA5, 0xC5, 0x7D, 0x15,
    0x25, 0xEB, 0x28, 0x47, 0x93, 0x9F, 0x43, 0xF0, 0xE8, 0x26, 0x02, 0xBC, 0x0F, 0x0B, 0xD0, 0xEB,
    0x54, 0x0A, 0x74, 0x02, 0x29, 0xCF, 0xFC, 0xEC, 0xCF, 0x8C, 0xE1, 0x3F, 0x74, 0x2D, 0x94, 0x4D,
    0x20, 0x0F, 0xBA, 0x44, 0xCE, 0x95, 0xA0, 0x1A, 0x2E, 0x44, 0x58, 0x10, 0x56, 0xD7, 0x4D, 0x90,
    0xCE, 0x6C, 0xB4, 0xD3, 0xD2, 0x54, 0x11, 0xC0, 0x75, 0xB7, 0xD4, 0x2C, 0x8D, 0xF4, 0x12, 0x97,
    0x4B, 0x3C, 0xB3, 0x2A, 0xD4, 0xDC, 0xC6, 0x3C, 0x54, 0xE5, 0x85, 0xDA, 0xD9, 0x97, 0x23, 0xFE,
    0x47, 0x0E, 0x05, 0xFE, 0xFB, 0xED, 0xF4, 0xED, 0x07, 0x0C, 0x72, 0xEB, 0x70, 0xFB, 0x96, 0xB7,
    0xC1, 0x8A, 0xD5, 0x02, 0xE6, 0xE3, 0x62, 0x0B, 0xEE, 0xFF, 0xF4, 0x33, 0x3C, 0x37, 0xB4, 0x59,
    0x75, 0xF4, 0x15, 0x60, 0xB7, 0x39, 0x07, 0xCE, 0xB3, 0x95, 0x3A, 0x15, 0xA9, 0x2B, 0xFB, 0xF3,
    0x3A, 0x18, 0xDF, 0x50, 0xE0, 0xE4, 0x93, 0x15, 0x73, 0x83, 0x64, 0xDA, 0x89, 0xB7, 0xCC, 0x55,
    0xE0, 0xC2, 0xB1, 0x1F, 0xEA, 0x42, 0x25, 0xE7, 0x2A, 0x8C, 0x8C, 0xB4, 0x18, 0x5A, 0x21, 0x8E,
    0xE5, 0xD6, 0x36, 0xAC, 0xF2, 0x1C, 0x2E, 0x94, 0xF8, 0xCA, 0x16, 0x74, 0x33, 0xFC, 0xCB, 0x27,
];
/// The group order, a 256-bit Solinas prime.
const Q: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];
/// The generator: the RFC hash to a point of "NextSSL RFC 5091 generator".
const GX: [u8; 192] = [
    0x94, 0xA6, 0x0B, 0x18, 0x38, 0xF6, 0xE8, 0x6B, 0x02, 0x8A, 0xD7, 0x86, 0xF6, 0x98, 0xC3, 0x9C,
    0x9C, 0x14, 0x6A, 0xDD, 0x71, 0xBC, 0xBF, 0xE6, 0xD1, 0x06, 0x39, 0x72, 0xE9, 0x98, 0xA6, 0xD5,
    0xE5, 0x36, 0x34, 0x4E, 0x21, 0xA1, 0x6E, 0xAF, 0x9B, 0x1D, 0x1D, 0x90, 0x84, 0x37, 0x29, 0xFE,
    0x4B, 0x4F, 0x81, 0xE2, 0xFE, 0x0A, 0x1F, 0xD5, 0x60, 0x0C, 0x66, 0xCA, 0x8C, 0x29, 0x48, 0x57,
    0xB6, 0xCA, 0x06, 0x4A, 0x37, 0xEC, 0xB5, 0xAD, 0xCB, 0x8E, 0x1E, 0x92, 0x4C, 0xD0, 0xB6, 0xC1,
    0xAF, 0xC5, 0x13, 0x29, 0x35, 0x47, 0x9D, 0xEC, 0x8C, 0x81, 0x8C, 0x83, 0xF7, 0x3B, 0x55, 0xEF,
    0xBC, 0x01, 0xF3, 0x33, 0x07, 0x9E, 0xED, 0xC6, 0x48, 0x45, 0xDE, 0x93, 0x27, 0xE4, 0x2D, 0xDF,
    0xCA, 0x28, 0xDF, 0x22, 0xEF, 0x2E, 0xFE, 0xA3, 0x7F, 0xB4, 0x13, 0x56, 0xB0, 0x30, 0x2B, 0x86,
    0xDF, 0x07, 0x41, 0x84, 0x0B, 0xF3, 0x12, 0xAB, 0x3C, 0x59, 0x50, 0xBE, 0x9D, 0xAC, 0x69, 0xE7,
    0x8C, 0x65, 0xA6, 0x2A, 0x2B, 0x65, 0x4C, 0x82, 0xFC, 0x06, 0xC0, 0x0D, 0xB2, 0x32, 0x6A, 0xC9,
    0x93, 0x94, 0x35, 0xB3, 0xA2, 0xDB, 0x40, 0xFF, 0x57, 0xA7, 0x64, 0xE8, 0xB2, 0xFB, 0x7B, 0xD1,
    0xC6, 0xB2, 0xA7, 0x7F, 0xF1, 0x0C, 0x85, 0x10, 0x19, 0xB4, 0x9F, 0x4B, 0x8C, 0xE7, 0x69, 0xF7,
];
/// Its y coordinate.
const GY: [u8; 192] = [
    0x26, 0xD0, 0xC7, 0x3A, 0x09, 0x59, 0xB0, 0x20, 0xC8, 0xCE, 0x79, 0x2D, 0x96, 0x09, 0x96, 0x6C,
    0xF8, 0xB7, 0xFF, 0x2E, 0xDB, 0x5B, 0x24, 0x28, 0xC5, 0xD9, 0xE2, 0xA1, 0xEE, 0x2E, 0x91, 0x52,
    0x37, 0xBB, 0x1B, 0xD8, 0x95, 0x71, 0xE8, 0x8F, 0x57, 0xC7, 0x84, 0x3C, 0x7C, 0x27, 0x6D, 0x7D,
    0x55, 0x7A, 0x79, 0x10, 0x18, 0x58, 0x9E, 0x49, 0xC7, 0x1A, 0x3F, 0x3F, 0xA1, 0x54, 0xB6, 0x1B,
    0xEA, 0x0E, 0xA2, 0xF4, 0xA9, 0x2D, 0x63, 0x7A, 0x94, 0x14, 0x51, 0x69, 0x2F, 0x8E, 0x37, 0x13,
    0xC9, 0x16, 0x35, 0xBA, 0x59, 0xA2, 0xF3, 0x53, 0x66, 0xA2, 0x7F, 0xA9, 0x6D, 0xED, 0x47, 0xFC,
    0xF4, 0x3C, 0xBD, 0xF2, 0x77, 0xF6, 0xB1, 0x63, 0xD0, 0xD2, 0x9E, 0x7F, 0x1E, 0x1E, 0x5A, 0x13,
    0x7A, 0xD2, 0x59, 0x9C, 0x90, 0x0F, 0x76, 0xBC, 0x28, 0x44, 0xB1, 0x11, 0xAE, 0xFA, 0xAC, 0xB4,
    0xB3, 0xF0, 0x6A, 0x57, 0x7E, 0x85, 0xF7, 0xF8, 0xB2, 0x76, 0x5A, 0x25, 0x51, 0xC7, 0xC7, 0x14,
    0xD9, 0x15, 0xB5, 0x9E, 0xB8, 0x56, 0x1F, 0x0A, 0xD5, 0x13, 0x43, 0xFF, 0xD1, 0xE1, 0x00, 0xDF,
    0x65, 0x26, 0x34, 0xEC, 0xB4, 0x83, 0x7A, 0x9E, 0xCB, 0xCC, 0xC7, 0x21, 0x19, 0xA9, 0x89, 0xFB,
    0x92, 0x0A, 0xFA, 0x17, 0xA5, 0x19, 0xAE, 0x83, 0x6E, 0x93, 0x6D, 0x73, 0xAF, 0x96, 0x4E, 0xFE,
];

/// An affine point; `None` is the point at infinity.
type Point = Option<(BigUint, BigUint)>;
/// An element `a + b i` of the quadratic extension, `i^2 = -1`.
type F2 = (BigUint, BigUint);

/// A set of parameters: the curve `y^2 = x^3 + 1`, a generator of order `q` and the hash function.
struct Curve<D> {
    p: BigUint,
    q: BigUint,
    g: Point,
    /// Bytes of a field element.
    len: usize,
    hash: std::marker::PhantomData<D>,
}

impl<D: Digest> Curve<D> {
    fn new(p: &[u8], q: &[u8], x: &[u8], y: &[u8]) -> Self {
        let n = BigUint::from_bytes_be;
        Curve {
            p: n(p),
            q: n(q),
            g: Some((n(x), n(y))),
            len: p.len(),
            hash: std::marker::PhantomData,
        }
    }

    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + &self.p - b) % &self.p
    }

    fn inv(&self, a: &BigUint) -> Result<BigUint> {
        let v = a.clone().mod_inverse(&self.p).and_then(|v| v.to_biguint());
        v.ok_or(Error::InvalidInput("a value has no inverse"))
    }

    fn mul2(&self, a: &F2, b: &F2) -> F2 {
        let (x, y) = (&a.0 * &b.0 % &self.p, &a.1 * &b.1 % &self.p);
        (self.sub(&x, &y), (&a.0 * &b.1 + &a.1 * &b.0) % &self.p)
    }

    fn pow2(&self, a: &F2, k: &BigUint) -> F2 {
        let mut r = (BigUint::from(1u8), BigUint::default());
        for b in k.to_bytes_be() {
            for i in (0..8).rev() {
                r = self.mul2(&r, &r);
                if b >> i & 1 == 1 {
                    r = self.mul2(&r, a);
                }
            }
        }
        r
    }

    fn inv2(&self, a: &F2) -> Result<F2> {
        let d = self.inv(&((&a.0 * &a.0 + &a.1 * &a.1) % &self.p))?;
        Ok((
            &a.0 * &d % &self.p,
            self.sub(&BigUint::default(), &(&a.1 * &d % &self.p)),
        ))
    }

    /// The slope of the line through both points; `None` for a vertical line.
    fn slope(&self, a: &(BigUint, BigUint), b: &(BigUint, BigUint)) -> Result<Option<BigUint>> {
        let (n, d) = if a.0 == b.0 {
            if (&a.1 + &b.1) % &self.p == BigUint::default() {
                return Ok(None);
            }
            (&a.0 * &a.0 * 3u8, &a.1 * 2u8)
        } else {
            (self.sub(&b.1, &a.1), self.sub(&b.0, &a.0))
        };
        Ok(Some(n * self.inv(&(d % &self.p))? % &self.p))
    }

    fn add(&self, a: &Point, b: &Point) -> Result<Point> {
        let (Some(a), Some(b)) = (a, b) else {
            return Ok(a.clone().or(b.clone()));
        };
        Ok(self.slope(a, b)?.map(|m| self.third(a, b, &m)))
    }

    fn third(
        &self,
        a: &(BigUint, BigUint),
        b: &(BigUint, BigUint),
        m: &BigUint,
    ) -> (BigUint, BigUint) {
        let x = self.sub(&self.sub(&(m * m % &self.p), &a.0), &b.0);
        let y = self.sub(&(m * self.sub(&a.0, &x) % &self.p), &a.1);
        (x, y)
    }

    fn mul(&self, k: &BigUint, a: &Point) -> Result<Point> {
        let mut r = None;
        for b in k.to_bytes_be() {
            for i in (0..8).rev() {
                r = self.add(&r, &r)?;
                if b >> i & 1 == 1 {
                    r = self.add(&r, a)?;
                }
            }
        }
        Ok(r)
    }

    /// One Miller step: `v` becomes `v + b`, the line goes to `num`, the vertical to `den`.
    fn step(
        &self,
        v: &mut Point,
        b: &Point,
        x: &F2,
        y: &BigUint,
        num: &mut F2,
        den: &mut F2,
    ) -> Result<()> {
        let (Some(a), Some(b)) = (v.clone(), b) else {
            return Err(Error::InvalidInput("a point of the wrong order"));
        };
        match self.slope(&a, b)? {
            None => {
                *num = self.mul2(num, &(self.sub(&x.0, &a.0), x.1.clone()));
                *v = None;
            }
            Some(m) => {
                let s = self.third(&a, b, &m);
                let l = self.sub(&self.sub(y, &a.1), &(&m * self.sub(&x.0, &a.0) % &self.p));
                *num = self.mul2(
                    num,
                    &(l, self.sub(&BigUint::default(), &(&m * &x.1 % &self.p))),
                );
                *den = self.mul2(den, &(self.sub(&x.0, &s.0), x.1.clone()));
                *v = Some(s);
            }
        }
        Ok(())
    }

    /// The modified Tate pairing. The cube root of unity is `(-1 - i sqrt 3) / 2`, as in the test data of the RFC
    /// (its text leaves out the division by 2).
    fn pairing(&self, a: &Point, b: &Point) -> Result<F2> {
        let Some((bx, by)) = b else {
            return Err(Error::InvalidInput("the point at infinity"));
        };
        let half = (&self.p - 1u8) >> 1;
        let root = BigUint::from(3u8).modpow(&((&self.p + 1u8) >> 2), &self.p);
        let x = (
            bx * &half % &self.p,
            bx * (root * &half % &self.p) % &self.p,
        );
        let one = || (BigUint::from(1u8), BigUint::default());
        let (mut n, mut d, mut v) = (one(), one(), a.clone());
        for i in (0..self.q.bits() - 1).rev() {
            (n, d) = (self.mul2(&n, &n), self.mul2(&d, &d));
            let w = v.clone();
            self.step(&mut v, &w, &x, by, &mut n, &mut d)?;
            if (&self.q >> i) % 2u8 == BigUint::from(1u8) {
                self.step(&mut v, a, &x, by, &mut n, &mut d)?;
            }
        }
        let e = (&self.p * &self.p - 1u8) / &self.q;
        Ok(self.pow2(&self.mul2(&n, &self.inv2(&d)?), &e))
    }

    fn hash(&self, parts: &[&[u8]]) -> Vec<u8> {
        parts
            .iter()
            .fold(D::new(), |h, p| h.chain_update(p))
            .finalize()
            .to_vec()
    }

    /// HashToRange, algorithm 4.1.1.
    fn to_range(&self, s: &[u8], n: &BigUint) -> BigUint {
        let a = self.hash(&[&vec![0; <D as Digest>::output_size()], s]);
        let b = self.hash(&[&a, s]);
        BigUint::from_bytes_be(&[a, b].concat()) % n
    }

    /// `m` with the bytes of HashBytes (algorithm 4.2.1) added.
    fn mask(&self, m: &[u8], key: &[u8]) -> Zeroizing<Vec<u8>> {
        let k = Zeroizing::new(self.hash(&[key]));
        let mut h = vec![0; k.len()];
        let mut out = Zeroizing::new(Vec::with_capacity(m.len()));
        for b in m.chunks(k.len()) {
            h = self.hash(&[&h]);
            let r = Zeroizing::new(self.hash(&[&h, &k]));
            out.extend(b.iter().zip(r.iter()).map(|(a, b)| a ^ b));
        }
        out
    }

    fn bytes(&self, v: &[&BigUint]) -> Vec<u8> {
        let mut out = Vec::with_capacity(v.len() * self.len);
        for x in v {
            let b = x.to_bytes_be();
            // zero is one byte long, so there is no difference in the length
            out.resize(out.len() + self.len - b.len(), 0);
            out.extend_from_slice(&b);
        }
        out
    }

    fn enc(&self, p: &Point) -> Result<Vec<u8>> {
        let p = p
            .as_ref()
            .ok_or(Error::InvalidInput("the point at infinity"))?;
        Ok(self.bytes(&[&p.0, &p.1]))
    }

    /// A point of the group of order `q`.
    fn dec(&self, b: &[u8]) -> Result<Point> {
        let (x, y) = b.split_at(self.len);
        let (x, y) = (BigUint::from_bytes_be(x), BigUint::from_bytes_be(y));
        let on = x < self.p
            && y < self.p
            && &y * &y % &self.p == (&x * &x % &self.p * &x + 1u8) % &self.p;
        let p = Some((x, y));
        if !on || self.mul(&self.q, &p)?.is_some() {
            return Err(Error::InvalidInput("not a point of the group"));
        }
        Ok(p)
    }

    /// A point of a ciphertext.
    fn ct_point(&self, b: &[u8]) -> Result<Point> {
        self.dec(b).map_err(|_| Error::AuthenticationFailed)
    }

    /// A uniform number in `1..q`.
    fn random(&self, rng: &mut dyn EntropySource) -> Result<BigUint> {
        let mut b = Zeroizing::new(vec![0u8; self.q.to_bytes_be().len() + 16]);
        rng.fill(&mut b)?;
        Ok(BigUint::from_bytes_be(&b) % (&self.q - 1u8) + 1u8)
    }

    /// The mask key of the message, the encoding `psi` of `w` and the hash of both (section 6.4.1, steps 5 and 6).
    fn keys(&self, w: &F2) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let psi = self.bytes(&[&w.1, &w.0]);
        let zeta = self.hash(&[&psi]);
        let xi = self.hash(&[&zeta, &psi]);
        (psi, Zeroizing::new([xi, zeta].concat()))
    }

    /// The one-time pad of the tag `u`.
    fn pad(&self, c0: &[u8], c1: &[u8], y: &[u8], psi: &[u8]) -> BigUint {
        let swap = |c: &[u8]| [&c[self.len..], &c[..self.len]].concat();
        let sigma = [&swap(c1)[..], &swap(c0), y, psi].concat();
        let eta = self.hash(&[&sigma]);
        let mu = self.hash(&[&eta, &sigma]);
        self.to_range(&[mu, eta].concat(), &self.q)
    }

    /// Bytes of a number modulo `q`.
    fn scalar(&self, v: &BigUint) -> Vec<u8> {
        let b = v.to_bytes_be();
        [vec![0; self.q.to_bytes_be().len() - b.len()], b].concat()
    }

    /// BBextractPriv, algorithm 6.3.1: D_0 || D_1.
    fn extract(&self, master: &[BigUint; 3], id: &[u8], r: &BigUint) -> Result<Vec<u8>> {
        let [a, b, g] = master;
        let y = (a * b + r * (a * self.to_range(id, &self.q) + g)) % &self.q;
        Ok([
            self.enc(&self.mul(&y, &self.g)?)?,
            self.enc(&self.mul(r, &self.g)?)?,
        ]
        .concat())
    }

    /// BBencrypt, algorithm 6.4.1: u || C_0 || C_1 || y.
    fn encrypt(
        &self,
        public: &(Point, Point, F2),
        id: &[u8],
        m: &[u8],
        s: &BigUint,
    ) -> Result<Vec<u8>> {
        let (p1, p3, v) = public;
        let (psi, key) = self.keys(&self.pow2(v, s));
        let c0 = self.enc(&self.mul(s, &self.g)?)?;
        let h = self.to_range(id, &self.q) * s % &self.q;
        let c1 = self.enc(&self.add(&self.mul(&h, p1)?, &self.mul(s, p3)?)?)?;
        let y = self.mask(m, &key);
        let u = (s + self.pad(&c0, &c1, &y, &psi)) % &self.q;
        Ok([self.scalar(&u), c0, c1, y.to_vec()].concat())
    }

    /// BBdecrypt, algorithm 6.5.1.
    fn decrypt(&self, v: &F2, key: &(Point, Point), ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (u, rest) = ct.split_at(self.q.to_bytes_be().len());
        let (c0, rest) = rest.split_at(2 * self.len);
        let (c1, y) = rest.split_at(2 * self.len);
        let u = BigUint::from_bytes_be(u);
        if u >= self.q {
            return Err(Error::AuthenticationFailed);
        }
        let a = self.pairing(&self.ct_point(c0)?, &key.0)?;
        let w = self.mul2(&a, &self.inv2(&self.pairing(&self.ct_point(c1)?, &key.1)?)?);
        let (psi, k) = self.keys(&w);
        let m = self.mask(y, &k);
        let s = (u + &self.q - self.pad(c0, c1, y, &psi)) % &self.q;
        if s == BigUint::default()
            || self.pow2(v, &s) != w
            || self.enc(&self.mul(&s, &self.g)?)? != c0
        {
            return Err(Error::AuthenticationFailed);
        }
        Ok(m)
    }

    /// P_1 || P_3 || v || ...
    fn public(&self, b: &[u8]) -> Result<(Point, Point, F2)> {
        let n = |i: usize| BigUint::from_bytes_be(&b[i * self.len..(i + 1) * self.len]);
        let v = (n(4), n(5));
        if v.0 >= self.p
            || v.1 >= self.p
            || self.pow2(&v, &self.q) != (BigUint::from(1u8), BigUint::default())
        {
            return Err(Error::InvalidInput("v is not in the target group"));
        }
        Ok((
            self.dec(&b[..2 * self.len])?,
            self.dec(&b[2 * self.len..4 * self.len])?,
            v,
        ))
    }
}

/// Bytes of a field element.
const L: usize = 192;
/// Largest message and identity.
const MAX: usize = 1 << 16;
const ID: usize = 1024;
const OVERHEAD: usize = 32 + 4 * L;
const PK: Len = Len::range(6 * L + 1, 6 * L + ID);
const SK: Len = Len::range(10 * L + 1, 10 * L + ID);

fn curve() -> Curve<Sha256> {
    Curve::new(&P, &Q, &GX, &GY)
}

struct Alg {
    id: Vec<u8>,
}

impl Pke for Alg {
    fn sizes(&self) -> Sizes {
        let r = |a, b| Some(Len::range(a, b));
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            ct: r(OVERHEAD, OVERHEAD + MAX),
            out: r(0, MAX),
            ctx: r(0, 0),
            ..Sizes::NONE
        }
    }

    /// Makes a new master key and the private key of one identity.
    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let (pk, sk) = generate(&self.id, rng)?;
        Ok((
            PublicKey::from_bytes(&pk, PK)?,
            PrivateKey::from_bytes(&sk, SK)?,
        ))
    }

    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        PK.check("pk", pk.len())?;
        Len::fixed(0).check("label", label.len())?;
        nextssl_core::check_len("pt", pt.len(), 0, MAX)?;
        seal(pk.as_bytes(), pt, rng)
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        SK.check("sk", sk.len())?;
        Len::fixed(0).check("label", label.len())?;
        nextssl_core::check_len("ct", ct.len(), OVERHEAD, OVERHEAD + MAX)?;
        open(sk.as_bytes(), ct)
    }
}

/// Registry constructor. `id`: the identity whose key a key generation makes.
pub fn new(params: &Params) -> Result<Box<dyn Pke>> {
    let id = params.opt_bytes("id")?.unwrap_or(b"user").to_vec();
    nextssl_core::check_len("id", id.len(), 1, 1024)?;
    Ok(Box::new(Alg { id }))
}

/// P_1 || P_3 || v || identity, D_0 || D_1 || public key.
fn generate(id: &[u8], rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let c = curve();
    let master = [c.random(rng)?, c.random(rng)?, c.random(rng)?];
    let p1 = c.mul(&master[0], &c.g)?;
    let v = c.pairing(&p1, &c.mul(&master[1], &c.g)?)?;
    let p3 = c.mul(&master[2], &c.g)?;
    let pk = [
        c.enc(&p1)?,
        c.enc(&p3)?,
        c.bytes(&[&v.0, &v.1]),
        id.to_vec(),
    ]
    .concat();
    let sk = Zeroizing::new([c.extract(&master, id, &c.random(rng)?)?, pk.clone()].concat());
    Ok((pk, sk))
}

fn seal(pk: &[u8], pt: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let c = curve();
    c.encrypt(&c.public(pk)?, &pk[6 * L..], pt, &c.random(rng)?)
}

fn open(sk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let c = curve();
    let v = c.public(&sk[4 * L..])?.2;
    c.decrypt(&v, &(c.dec(&sk[..2 * L])?, c.dec(&sk[2 * L..4 * L])?), ct)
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

    /// Gives the bytes in order (test only).
    struct Fixed(Vec<u8>);
    impl EntropySource for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            let rest = self.0.split_off(out.len());
            out.copy_from_slice(&self.0);
            self.0 = rest;
            Ok(())
        }
    }

    fn small(v: &serde_json::Value) -> Curve<sha1::Sha1> {
        let h = |n: &str| unhex(&v[n]);
        Curve::new(
            &h("p_hex"),
            &h("q_hex"),
            &h("generator_hex")[..24],
            &h("generator_hex")[24..],
        )
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = &j["vectors"][0];
        let h = |n: &str| unhex(&v[n]);
        let (pk, sk) = generate(&h("identity_hex"), &mut Fixed(h("seed_hex"))).unwrap();
        assert_eq!((&pk, &sk[..4 * L]), (&h("pk_hex"), &h("user_key_hex")[..]));
        let mut ct = seal(&pk, &h("pt_hex"), &mut Fixed(h("rnd_hex"))).unwrap();
        assert_eq!(ct, h("ct_hex"));
        assert_eq!(open(&sk, &ct).unwrap()[..], h("pt_hex"));
        for i in [31, 40, 32 + 2 * L, ct.len() - 1] {
            ct[i] ^= 1;
            assert!(open(&sk, &ct).is_err());
            ct[i] ^= 1;
        }
    }

    /// Sections 7.7 and 7.8 of the RFC: setup, key extraction, encryption and decryption.
    #[test]
    fn rfc_5091() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = &j["vectors"][1];
        let h = |n: &str| unhex(&v[n]);
        let c = small(v);
        let num = BigUint::from_bytes_be;
        let m = h("master_hex");
        let master: [BigUint; 3] =
            std::array::from_fn(|i| num(&m[i * m.len() / 3..(i + 1) * m.len() / 3]));
        let public = c.public(&h("public_hex")).unwrap();
        assert_eq!(c.mul(&master[0], &c.g).unwrap(), public.0);
        assert_eq!(c.mul(&master[2], &c.g).unwrap(), public.1);
        assert_eq!(
            c.pairing(&public.0, &c.dec(&h("p2_hex")).unwrap()).unwrap(),
            public.2
        );
        let key = c
            .extract(&master, &h("identity_hex"), &num(&h("r_hex")))
            .unwrap();
        assert_eq!(key, h("user_key_hex"));
        let ct = c
            .encrypt(&public, &h("identity_hex"), &h("pt_hex"), &num(&h("s_hex")))
            .unwrap();
        assert_eq!(ct, h("ct_hex"));
        let key = (c.dec(&key[..48]).unwrap(), c.dec(&key[48..]).unwrap());
        assert_eq!(c.decrypt(&public.2, &key, &ct).unwrap()[..], h("pt_hex"));
    }
}
