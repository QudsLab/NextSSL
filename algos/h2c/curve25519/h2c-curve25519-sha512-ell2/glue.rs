//! curve25519_XMD:SHA-512_ELL2_RO_ and _NU_. Follows RFC 9380, sections 4.1, 5.2, 5.3 and 6.7.1. The output is both
//! affine coordinates of the Montgomery curve, u || v, 32 bytes each, little-endian as in RFC 7748. The field is
//! computed with the crate named in algo.toml. Not constant time.

use nextssl_core::{Error, HashToCurve, Len, Params, Result, Sizes};
use num_bigint_dig::{BigUint, ModInverse};
use sha2::{Digest, Sha512};

/// Bytes of a field element.
const N: usize = 32;
/// Bytes of hash output per field element.
const L: usize = 48;
const OUT: Len = Len::fixed(2 * N);
const DST: Len = Len::range(1, 255);
/// The curve is `v^2 = u^3 + J u^2 + u`.
const J: u32 = 486662;
/// Doublings that clear the cofactor.
const COFACTOR: usize = 3;

struct Curve {
    p: BigUint,
    /// `-J`.
    j: BigUint,
}

type Point = Option<(BigUint, BigUint)>;

/// expand_message_xmd with SHA-512.
fn expand(msg: &[u8], dst: &[u8], n: usize) -> Vec<u8> {
    let tail = [dst, &[dst.len() as u8]].concat();
    let size = (n as u16).to_be_bytes();
    let b0 = Sha512::new()
        .chain_update([0u8; 128])
        .chain_update(msg)
        .chain_update(size)
        .chain_update([0])
        .chain_update(&tail)
        .finalize();
    let mut out = Vec::new();
    let mut last = [0u8; 64];
    for i in 1..=n.div_ceil(64) as u8 {
        let x: Vec<u8> = b0.iter().zip(last).map(|(a, b)| a ^ b).collect();
        last = Sha512::new()
            .chain_update(x)
            .chain_update([i])
            .chain_update(&tail)
            .finalize()
            .into();
        out.extend_from_slice(&last);
    }
    out.truncate(n);
    out
}

impl Curve {
    fn new() -> Self {
        let p = (BigUint::from(1u8) << 255) - 19u8;
        let j = &p - J;
        Curve { p, j }
    }

    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + &self.p - b) % &self.p
    }

    /// `a^-1`, 0 for 0.
    fn inv(&self, a: &BigUint) -> BigUint {
        let i = a.clone().mod_inverse(&self.p).and_then(|v| v.to_biguint());
        i.unwrap_or_default()
    }

    /// A square root, if there is one.
    fn sqrt(&self, a: &BigUint) -> Option<BigUint> {
        let e = (&self.p + 3u8) >> 3;
        let mut r = a.modpow(&e, &self.p);
        if &r * &r % &self.p != *a {
            // times sqrt(-1) = 2^((p - 1) / 4)
            r = r * BigUint::from(2u8).modpow(&((&self.p - 1u8) >> 2), &self.p) % &self.p;
        }
        (&r * &r % &self.p == *a).then_some(r)
    }

    /// map_to_curve_elligator2 (Z = 2).
    fn map(&self, u: &BigUint) -> Result<Point> {
        let one = BigUint::from(1u8);
        let d = (u * u * 2u8 + 1u8) % &self.p;
        let mut x1 = &self.j * self.inv(&d) % &self.p;
        if x1 == BigUint::default() {
            x1 = self.j.clone();
        }
        let g = |x: &BigUint| ((x + J) * x + &one) % &self.p * x % &self.p;
        let odd = |y: &BigUint| y % 2u8 == one;
        let (x, y, sign) = match self.sqrt(&g(&x1)) {
            Some(y) => (x1, y, true),
            None => {
                let x2 = self.sub(&self.j, &x1);
                let y = self.sqrt(&g(&x2)).ok_or(Error::Backend("no point"))?;
                (x2, y, false)
            }
        };
        let y = if odd(&y) == sign {
            y
        } else {
            self.sub(&BigUint::default(), &y)
        };
        Ok(Some((x, y)))
    }

    fn add(&self, a: &Point, b: &Point) -> Point {
        let (Some((x1, y1)), Some((x2, y2))) = (a, b) else {
            return a.clone().or(b.clone());
        };
        let m = if x1 == x2 {
            if (y1 + y2) % &self.p == BigUint::default() {
                return None;
            }
            ((x1 * 3u8 + J * 2) * x1 + 1u8) * self.inv(&(y1 * 2u8 % &self.p)) % &self.p
        } else {
            self.sub(y2, y1) * self.inv(&self.sub(x2, x1)) % &self.p
        };
        let x3 = self.sub(
            &self.sub(&self.sub(&(&m * &m % &self.p), &BigUint::from(J)), x1),
            x2,
        );
        let y3 = self.sub(&(m * self.sub(x1, &x3) % &self.p), y1);
        Some((x3, y3))
    }

    fn finish(&self, p: Point) -> Result<Vec<u8>> {
        let p = (0..COFACTOR).fold(p, |p, _| self.add(&p, &p));
        // a message that hashes to the point at infinity is not known and has no affine form
        let (x, y) = p.ok_or(Error::Backend("the point at infinity"))?;
        let mut out = x.to_bytes_le();
        out.resize(N, 0);
        out.extend(y.to_bytes_le());
        out.resize(2 * N, 0);
        Ok(out)
    }

    fn elements(&self, msg: &[u8], dst: &[u8], n: usize) -> Result<Vec<Point>> {
        DST.check("dst", dst.len())?;
        let b = expand(msg, dst, n * L);
        b.chunks(L)
            .map(|c| self.map(&(BigUint::from_bytes_be(c) % &self.p)))
            .collect()
    }
}

struct Alg;

impl HashToCurve for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            out: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn hash(&self, msg: &[u8], dst: &[u8]) -> Result<Vec<u8>> {
        let c = Curve::new();
        let q = c.elements(msg, dst, 2)?;
        c.finish(c.add(&q[0], &q[1]))
    }

    fn encode(&self, msg: &[u8], dst: &[u8]) -> Result<Vec<u8>> {
        let c = Curve::new();
        let q = c.elements(msg, dst, 1)?;
        c.finish(q[0].clone())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn HashToCurve>> {
    Ok(Box::new(Alg))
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
        for v in j["vectors"].as_array().unwrap() {
            let (m, d) = (unhex(&v["msg_hex"]), unhex(&v["dst_hex"]));
            let got = if v["op"] == "hash" {
                Alg.hash(&m, &d)
            } else {
                Alg.encode(&m, &d)
            };
            assert_eq!(got.unwrap(), unhex(&v["out_hex"]), "{}", v["id"]);
        }
        assert!(Alg.hash(b"abc", b"").is_err());
        assert!(Alg.encode(b"abc", &[b'x'; 256]).is_err());
    }
}
