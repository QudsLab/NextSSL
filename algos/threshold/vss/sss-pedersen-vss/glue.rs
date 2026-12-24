//! Pedersen verifiable secret sharing (CRYPTO 1991), information-theoretically hiding. The scheme steps follow
//! dedis/kyber commit 3194be036a90, share/vss/pedersen; the big-number or group arithmetic is the crate named in
//! algo.toml. Group: ristretto255, hash: SHA-512. The secret is a scalar: 32 bytes little-endian below the group order.
//! Every share carries the public commitments, and `combine` checks each share against them.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Sizes, Threshold, Zeroizing};
use sha2::{Digest, Sha512};

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-sss-pedersen-vss-v1";
const MAX_N: usize = 32;
const SHARE: Len = Len::range(3, 1 << 16);

/// Decodes a group element (canonical encodings only).
fn point(b: &[u8]) -> Result<RistrettoPoint> {
    CompressedRistretto::from_slice(b)
        .ok()
        .and_then(|p| p.decompress())
        .ok_or(Error::InvalidInput("not a ristretto255 element"))
}
fn enc(p: &RistrettoPoint) -> [u8; 32] {
    p.compress().to_bytes()
}
/// Decodes a scalar below the group order.
fn scalar(b: &[u8]) -> Result<Scalar> {
    <[u8; 32]>::try_from(b)
        .ok()
        .and_then(|b| Option::from(Scalar::from_canonical_bytes(b)))
        .ok_or(Error::InvalidInput("not a scalar below the group order"))
}
/// A uniform non-zero scalar.
fn draw(rng: &mut dyn EntropySource) -> Result<Scalar> {
    let mut b = Zeroizing::new([0u8; 64]);
    for _ in 0..100 {
        rng.fill(&mut b[..])?;
        let s = Scalar::from_bytes_mod_order_wide(&b);
        if s != Scalar::ZERO {
            return Ok(s);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable scalar",
    ))
}
/// SHA-512(LABEL || "-group" || parts) as a group element of unknown logarithm.
fn to_group(parts: &[&[u8]]) -> RistrettoPoint {
    let mut h = Sha512::new_with_prefix(LABEL);
    h.update(b"-group");
    for p in parts {
        h.update(p);
    }
    RistrettoPoint::from_uniform_bytes(&h.finalize().into())
}
/// Lagrange coefficients at 0 for the points `ids` (different and not zero).
fn interpolate(ids: &[u16]) -> Vec<Scalar> {
    let f = |i: &u16| Scalar::from(*i);
    ids.iter()
        .map(|i| {
            let others = || ids.iter().filter(|j| *j != i);
            let num: Scalar = others().map(f).product();
            let den: Scalar = others().map(|j| f(j) - f(i)).product();
            num * den.invert()
        })
        .collect()
}

/// Coefficients of a random polynomial with the given constant term.
fn polynomial(
    secret: Scalar,
    t: usize,
    rng: &mut dyn EntropySource,
) -> Result<Zeroizing<Vec<Scalar>>> {
    let mut a = Zeroizing::new(vec![secret]);
    for _ in 1..t {
        a.push(draw(rng)?);
    }
    Ok(a)
}

/// The polynomial at `x`.
fn evaluate(a: &[Scalar], x: u16) -> Scalar {
    a.iter()
        .rev()
        .fold(Scalar::ZERO, |v, a| v * Scalar::from(x) + a)
}

/// The committed polynomial at `x`.
fn evaluate_points(a: &[RistrettoPoint], x: u16) -> RistrettoPoint {
    let zero = RistrettoPoint::identity();
    a.iter().rev().fold(zero, |v, a| v * Scalar::from(x) + a)
}

fn points(b: &[u8]) -> Result<Vec<RistrettoPoint>> {
    b.chunks(32).map(point).collect()
}

fn enc_all(p: &[RistrettoPoint]) -> Vec<u8> {
    p.iter().flat_map(enc).collect()
}

type Parsed<'a> = (usize, usize, Vec<(u16, &'a [u8])>);

/// Checks the common front `t || n || index` (one byte each) and the set of shares; returns t, n and
/// `(index, body)` of every share.
fn header(shares: &[Share]) -> Result<Parsed<'_>> {
    let first = shares
        .first()
        .ok_or(Error::InvalidInput("no shares"))?
        .as_bytes();
    let &[t, n, _, ..] = first else {
        return Err(Error::InvalidInput("a share is too short"));
    };
    let (t, n) = (usize::from(t), usize::from(n));
    nextssl_core::check_threshold(t, n, MAX_N)?;
    let mut all = Vec::with_capacity(shares.len());
    for s in shares {
        let s = s.as_bytes();
        if s.len() != first.len() || s[..2] != first[..2] || s[2] < 1 || usize::from(s[2]) > n {
            return Err(Error::InvalidInput("the shares do not belong together"));
        }
        let i = u16::from(s[2]);
        if all.iter().any(|(j, _)| *j == i) {
            return Err(Error::InvalidInput("duplicate share"));
        }
        all.push((i, &s[3..]));
    }
    if all.len() < t {
        return Err(Error::InvalidInput("too few shares"));
    }
    Ok((t, n, all))
}

/// A share: `t || n || index || body`.
fn pack(t: usize, n: usize, i: u16, body: &[u8]) -> Result<Share> {
    Share::from_bytes(&[&[t as u8, n as u8, i as u8], body].concat(), SHARE)
}

struct Alg;

impl Threshold for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(32)),
            ..Sizes::NONE
        }
    }

    fn max_parties(&self) -> usize {
        MAX_N
    }

    fn split(
        &self,
        secret: &[u8],
        t: usize,
        n: usize,
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<Share>> {
        nextssl_core::check_threshold(t, n, MAX_N)?;
        let s = scalar(secret)?;
        let (a, b) = (polynomial(s, t, rng)?, polynomial(draw(rng)?, t, rng)?);
        let h = to_group(&[b"h"]);
        let c: Vec<_> = a
            .iter()
            .zip(b.iter())
            .map(|(a, b)| RistrettoPoint::mul_base(a) + h * b)
            .collect();
        let c = enc_all(&c);
        (1..=n as u16)
            .map(|i| {
                let two = [evaluate(&a, i).to_bytes(), evaluate(&b, i).to_bytes()].concat();
                pack(t, n, i, &[two, c.clone()].concat())
            })
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        let (t, _, all) = header(shares)?;
        let bad = || Error::InvalidInput("a share does not fit the commitments");
        let commitments = &all[0].1.get(64..).ok_or_else(bad)?;
        if commitments.len() != 32 * t {
            return Err(bad());
        }
        let c = points(commitments)?;
        let h = to_group(&[b"h"]);
        let mut secret = Scalar::ZERO;
        let ids: Vec<u16> = all.iter().map(|s| s.0).collect();
        for ((i, b), l) in all.iter().zip(interpolate(&ids)) {
            let (s, r) = (scalar(&b[..32])?, scalar(&b[32..64])?);
            if b[64..] != **commitments
                || RistrettoPoint::mul_base(&s) + h * r != evaluate_points(&c, *i)
            {
                return Err(bad());
            }
            secret += s * l;
        }
        Ok(Zeroizing::new(secret.to_bytes().to_vec()))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Threshold>> {
    Ok(Box::new(Alg))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn copy(s: &Share) -> Share {
        Share::from_bytes(s.as_bytes(), SHARE).unwrap()
    }

    /// Shares made by the separate Python implementation.
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let s = v["shares_hex"].as_array().unwrap();
            let s: Vec<Share> = s
                .iter()
                .map(|s| Share::from_bytes(&unhex(s), SHARE).unwrap())
                .collect();
            assert_eq!(
                Alg.combine(&s).unwrap()[..],
                unhex(&v["secret_hex"]),
                "{}",
                v["id"]
            );
        }
    }

    /// Every t of n shares give the secret, fewer never do, a changed share is noticed.
    #[test]
    fn every_subset() {
        let secret = [5u8; 32];
        for (t, n) in [(1, 2), (2, 3), (3, 5), (4, 4)] {
            let all = Alg.split(&secret, t, n, &mut Stream(9)).unwrap();
            assert_eq!(all.len(), n);
            for m in 1u32..1 << n {
                let some: Vec<Share> = (0..n)
                    .filter(|i| m >> i & 1 == 1)
                    .map(|i| copy(&all[i]))
                    .collect();
                match Alg.combine(&some) {
                    Ok(s) => assert!(some.len() >= t && s[..] == secret),
                    Err(_) => assert!(some.len() < t, "{t} {n} {m:b}"),
                }
            }
            for at in [0, 3, all[0].as_bytes().len() - 1] {
                let mut b = all[0].as_bytes().to_vec();
                b[at] ^= 1;
                let mut some: Vec<Share> = all.iter().map(copy).collect();
                some[0] = Share::from_bytes(&b, SHARE).unwrap();
                assert!(Alg.combine(&some).is_err(), "{t} {n} byte {at}");
            }
        }
        assert!(Alg.split(&secret, 0, 3, &mut Stream(1)).is_err());
        assert!(Alg.split(&secret, 4, 3, &mut Stream(1)).is_err());
        assert!(Alg.combine(&[]).is_err());
    }
}
