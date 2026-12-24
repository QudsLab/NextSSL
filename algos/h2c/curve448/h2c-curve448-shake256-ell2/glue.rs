//! curve448_XOF:SHAKE256_ELL2_RO_ and _NU_. Follows RFC 9380, sections 4.1, 5.2, 5.3 and 6.7.1. The output is both
//! affine coordinates of the Montgomery curve, u || v, 56 bytes each, little-endian as in RFC 7748. The field is
//! computed with the crate named in algo.toml. Not constant time.

use nextssl_core::{Error, HashToCurve, Len, Params, Result, Sizes};
use num_bigint_dig::{BigUint, ModInverse};
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;

/// Bytes of a field element.
const N: usize = 56;
/// Bytes of hash output per field element.
const L: usize = 84;
const OUT: Len = Len::fixed(2 * N);
const DST: Len = Len::range(1, 255);
/// The curve is `v^2 = u^3 + J u^2 + u`.
const J: u32 = 156326;
/// Doublings that clear the cofactor.
const COFACTOR: usize = 2;

struct Curve {
    p: BigUint,
    /// `-J`.
    j: BigUint,
}

type Point = Option<(BigUint, BigUint)>;

/// expand_message_xof with SHAKE256.
fn expand(msg: &[u8], dst: &[u8], n: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    [msg, &(n as u16).to_be_bytes(), dst, &[dst.len() as u8]]
        .iter()
        .for_each(|p| h.update(p));
    let mut out = vec![0; n];
    h.finalize_xof().read(&mut out);
    out
}

impl Curve {
    fn new() -> Self {
        let p = (BigUint::from(1u8) << 448) - (BigUint::from(1u8) << 224) - 1u8;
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
        let r = a.modpow(&((&self.p + 1u8) >> 2), &self.p);
        (&r * &r % &self.p == *a).then_some(r)
    }

    /// map_to_curve_elligator2 (Z = -1).
    fn map(&self, u: &BigUint) -> Result<Point> {
        let one = BigUint::from(1u8);
        let d = self.sub(&one, &(u * u % &self.p));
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
