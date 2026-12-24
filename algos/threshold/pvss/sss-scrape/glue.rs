//! SCRAPE publicly verifiable secret sharing (Cascudo, David, ACNS 2017), random-oracle variant. The scheme steps
//! follow input-output-hk/pvss-haskell commit a009676f5817; the big-number or group arithmetic is the crate named in
//! algo.toml. Group: ristretto255, hash: SHA-512. A share holds the private key of the party and the public transcript:
//! commitments, masked secret, and for every party the public key, the encrypted share and its proof. `split` also
//! makes the key pairs; `combine` checks the whole transcript, with the dual-code test of SCRAPE instead of an
//! evaluation in the exponent.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Sizes, Threshold, Zeroizing};
use sha2::{Digest, Sha512};

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-sss-scrape-v1";
const MAX_N: usize = 32;
const SHARE: Len = Len::range(3, 1 << 16);
/// Bytes of the masked secret.
const SECRET: usize = 32;

/// The proof that `x = g^s` and `y = k^s` share the exponent: challenge and answer.
fn prove(
    k: &RistrettoPoint,
    s: &Scalar,
    x: &RistrettoPoint,
    y: &RistrettoPoint,
    g: &RistrettoPoint,
    w: &Scalar,
) -> [Scalar; 2] {
    let c = challenge(&[
        b"dleq",
        &enc(k),
        &enc(x),
        &enc(y),
        &enc(&(g * w)),
        &enc(&(k * w)),
    ]);
    [c, w - c * s]
}

fn check(
    k: &RistrettoPoint,
    x: &RistrettoPoint,
    y: &RistrettoPoint,
    g: &RistrettoPoint,
    p: &[Scalar],
) -> bool {
    let (a, b) = (g * p[1] + x * p[0], k * p[1] + y * p[0]);
    challenge(&[b"dleq", &enc(k), &enc(x), &enc(y), &enc(&a), &enc(&b)]) == p[0]
}

/// The secret is masked with a hash of the shared group element.
fn mask(secret: &[u8], s: &RistrettoPoint) -> Zeroizing<Vec<u8>> {
    let m = Sha512::new_with_prefix(LABEL)
        .chain_update(b"mask")
        .chain_update(enc(s))
        .finalize();
    Zeroizing::new(secret.iter().zip(m).map(|(s, m)| s ^ m).collect())
}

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
/// SHA-512(LABEL || parts) as a scalar.
fn challenge(parts: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new_with_prefix(LABEL);
    for p in parts {
        h.update(p);
    }
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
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
/// Decodes consecutive scalars; None when one is not canonical.
fn scalars(b: &[u8]) -> Option<Vec<Scalar>> {
    b.chunks(32).map(|c| scalar(c).ok()).collect()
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
        nextssl_core::check_len("secret", secret.len(), SECRET, SECRET)?;
        let g = to_group(&[b"g"]);
        let a = polynomial(draw(rng)?, t, rng)?;
        let v: Vec<RistrettoPoint> = (1..=n as u16).map(|i| g * evaluate(&a, i)).collect();
        // the key pairs of the parties: private x, public y = G^x
        let keys = (0..n).map(|_| draw(rng)).collect::<Result<Vec<Scalar>>>()?;
        let mut transcript = enc_all(&v);
        transcript.extend_from_slice(&mask(secret, &RistrettoPoint::mul_base(&a[0])));
        for (i, x) in (1u16..).zip(&keys) {
            let (y, s) = (RistrettoPoint::mul_base(x), evaluate(&a, i));
            let e = y * s;
            let p = prove(&y, &s, &(g * s), &e, &g, &draw(rng)?);
            transcript.extend_from_slice(&enc_all(&[y, e]));
            p.iter()
                .for_each(|p| transcript.extend_from_slice(&p.to_bytes()));
        }
        (1u16..)
            .zip(&keys)
            .map(|(i, x)| pack(t, n, i, &[&x.to_bytes()[..], &transcript].concat()))
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        let (t, n, all) = header(shares)?;
        let bad = || Error::InvalidInput("the public transcript does not verify");
        let commitments = 32 * n;
        let transcript = &all[0].1.get(32..).ok_or_else(bad)?;
        if transcript.len() != commitments + SECRET + 128 * n
            || all.iter().any(|s| s.1[32..] != **transcript)
        {
            return Err(bad());
        }
        let g = to_group(&[b"g"]);
        let v = points(&transcript[..commitments])?;
        let masked = &transcript[commitments..commitments + SECRET];
        let rows = &transcript[commitments + SECRET..];
        // SCRAPE: the committed shares lie on a polynomial of degree below t, tested with a random word of the dual code
        if t < n {
            let seed = challenge(&[b"dual", transcript]);
            let r: Vec<Scalar> = (0..(n - t) as u32)
                .map(|k| challenge(&[b"dual", &seed.to_bytes(), &k.to_be_bytes()]))
                .collect();
            let mut sum = RistrettoPoint::identity();
            for i in 1..=n as u16 {
                let den: Scalar = (1..=n as u16)
                    .filter(|j| *j != i)
                    .map(|j| Scalar::from(i) - Scalar::from(j))
                    .product();
                sum += v[usize::from(i) - 1] * (evaluate(&r, i) * den.invert());
            }
            if sum != RistrettoPoint::identity() {
                return Err(bad());
            }
        }
        // everybody can check the dealer: every encrypted share fits the commitments
        for (i, row) in (1u16..).zip(rows.chunks(128)) {
            let (y, e) = (point(&row[..32])?, point(&row[32..64])?);
            let p = scalars(&row[64..]).ok_or_else(bad)?;
            if !check(&y, &v[usize::from(i) - 1], &e, &g, &p) {
                return Err(bad());
            }
        }
        let ids: Vec<u16> = all.iter().map(|s| s.0).collect();
        let mut s = RistrettoPoint::identity();
        for ((i, b), l) in all.iter().zip(interpolate(&ids)) {
            let (x, row) = (scalar(&b[..32])?, &rows[128 * (usize::from(*i) - 1)..]);
            if x == Scalar::ZERO || enc(&RistrettoPoint::mul_base(&x))[..] != row[..32] {
                return Err(Error::InvalidInput(
                    "the private key does not fit its public key",
                ));
            }
            s += point(&row[32..64])? * (x.invert() * l);
        }
        Ok(mask(masked, &s))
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
