//! Gennaro-Jarecki-Krawczyk-Rabin distributed key generation (EUROCRYPT 1999). The scheme steps follow
//! coinbase/kryptology commit eef703320df4, pkg/dkg/gennaro; the big-number or group arithmetic is the crate named in
//! algo.toml. Group: ristretto255, hash: SHA-512. The secret is a scalar: 32 bytes little-endian below the group order.
//! `split` and `combine` are dealer sharing with Feldman commitments in the same share format. DKG: `start` returns
//! `party || commitments || share pairs for parties 1..n`; the pairs are SECRET, so this message must travel over
//! channels that show each party only its own pair (blank the others). Any complaint aborts the run.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use nextssl_core::{
    EntropySource, Error, Len, Params, Result, Share, Sizes, Threshold, ThresholdOp,
    ThresholdSession, ThresholdState, ThresholdStep, Zeroizing,
};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-thr-gjkr-dkg-v1";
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

/// One protocol round: a closure over the records of all parties.
struct Round<F>(F);

type Records = BTreeMap<u16, Vec<u8>>;
type Started = (Box<dyn ThresholdState>, Vec<u8>);

impl<F: FnOnce(&[u8]) -> Result<ThresholdStep> + Send> ThresholdState for Round<F> {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<ThresholdStep> {
        let round = *self;
        (round.0)(msg)
    }
}

/// Parses a list of `u32be(len) || u16be(party) || payload`; every party once, all payloads `size` bytes.
fn records(msg: &[u8], n: u16, size: usize) -> Result<Records> {
    let bad = Error::InvalidInput("malformed message list");
    let mut out = Records::new();
    if msg.is_empty() || msg.len() % (6 + size) != 0 {
        return Err(bad);
    }
    for r in msg.chunks(6 + size) {
        let id = u16::from_be_bytes([r[4], r[5]]);
        if r[..4] != (size as u32 + 2).to_be_bytes()
            || id < 1
            || id > n
            || out.insert(id, r[6..].to_vec()).is_some()
        {
            return Err(bad);
        }
    }
    Ok(out)
}

/// This party's record must be in the list, unchanged.
fn own(r: &Records, party: u16, payload: &[u8]) -> Result<()> {
    if r.get(&party).map(|p| &p[..]) != Some(payload) {
        return Err(Error::ProtocolAborted(
            "the list does not carry this party's own message",
        ));
    }
    Ok(())
}

fn message(party: u16, payload: &[u8]) -> Vec<u8> {
    [&party.to_be_bytes()[..], payload].concat()
}

fn dkg(session: &ThresholdSession, rng: &mut dyn EntropySource) -> Result<Started> {
    if !session.input.is_empty() || session.n < 2 {
        return Err(Error::InvalidInput(
            "dkg takes no input and needs at least 2 parties",
        ));
    }
    let (t, n, party) = (usize::from(session.t), session.n, session.party);
    let h = to_group(&[b"h"]);
    let (a, b) = (
        polynomial(draw(rng)?, t, rng)?,
        polynomial(draw(rng)?, t, rng)?,
    );
    let c: Vec<_> = a
        .iter()
        .zip(b.iter())
        .map(|(a, b)| RistrettoPoint::mul_base(a) + h * b)
        .collect();
    let mut first = enc_all(&c);
    for to in 1..=n {
        first.extend_from_slice(&evaluate(&a, to).to_bytes());
        first.extend_from_slice(&evaluate(&b, to).to_bytes());
    }
    let sent = message(party, &first);
    let size = first.len();
    let abort =
        || Error::ProtocolAborted("a dealer sent a share that does not fit its commitments");
    let state = Round(move |msg: &[u8]| {
        let r = records(msg, n, size)?;
        own(&r, party, &first)?;
        if r.len() != usize::from(n) {
            return Err(Error::InvalidInput("the message of every party is needed"));
        }
        // round 1: Pedersen shares
        let mut mine = Zeroizing::new(Vec::new());
        for p in r.values() {
            let c = points(&p[..32 * t])?;
            let at = 32 * t + 64 * (usize::from(party) - 1);
            let (s, u) = (scalar(&p[at..at + 32])?, scalar(&p[at + 32..at + 64])?);
            if RistrettoPoint::mul_base(&s) + h * u != evaluate_points(&c, party) {
                return Err(abort());
            }
            mine.push(s);
        }
        // round 2: Feldman commitments to the same polynomials
        let a: Vec<_> = a.iter().map(RistrettoPoint::mul_base).collect();
        let second = enc_all(&a);
        let sent = message(party, &second);
        let last = Round(move |msg: &[u8]| {
            let r = records(msg, n, 32 * t)?;
            own(&r, party, &second)?;
            if r.len() != usize::from(n) {
                return Err(Error::InvalidInput("the message of every party is needed"));
            }
            let mut sum = vec![RistrettoPoint::identity(); t];
            for (p, s) in r.values().zip(mine.iter()) {
                let a = points(p)?;
                if RistrettoPoint::mul_base(s) != evaluate_points(&a, party) {
                    return Err(abort());
                }
                sum.iter_mut().zip(a).for_each(|(s, a)| *s += a);
            }
            let x: Scalar = mine.iter().sum();
            let share = pack(
                t,
                n.into(),
                party,
                &[&x.to_bytes()[..], &enc_all(&sum)].concat(),
            )?;
            Ok(ThresholdStep::Done(
                Zeroizing::new(share.as_bytes().to_vec()),
                None,
            ))
        });
        Ok(ThresholdStep::Send(Box::new(last), sent))
    });
    Ok((Box::new(state), sent))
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
        let a = polynomial(s, t, rng)?;
        let c: Vec<_> = a.iter().map(RistrettoPoint::mul_base).collect();
        let c = enc_all(&c);
        (1..=n as u16)
            .map(|i| pack(t, n, i, &[&evaluate(&a, i).to_bytes()[..], &c].concat()))
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        let (t, _, all) = header(shares)?;
        let bad = || Error::InvalidInput("a share does not fit the commitments");
        let commitments = &all[0].1.get(32..).ok_or_else(bad)?;
        if commitments.len() != 32 * t {
            return Err(bad());
        }
        let c = points(commitments)?;
        let mut secret = Scalar::ZERO;
        let ids: Vec<u16> = all.iter().map(|s| s.0).collect();
        for ((i, b), l) in all.iter().zip(interpolate(&ids)) {
            let s = scalar(&b[..32])?;
            if b[32..] != **commitments || RistrettoPoint::mul_base(&s) != evaluate_points(&c, *i) {
                return Err(bad());
            }
            secret += s * l;
        }
        Ok(Zeroizing::new(secret.to_bytes().to_vec()))
    }

    fn start(&self, session: &ThresholdSession, rng: &mut dyn EntropySource) -> Result<Started> {
        nextssl_core::check_threshold(session.t.into(), session.n.into(), MAX_N)?;
        nextssl_core::check_party(session.party.into(), session.n.into())?;
        match session.op {
            ThresholdOp::Dkg => dkg(session, rng),
            ThresholdOp::Sign => Err(Error::Unsupported),
        }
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

    fn session(op: ThresholdOp, party: u16, t: u16, n: u16, input: &[u8]) -> ThresholdSession {
        ThresholdSession {
            op,
            party,
            t,
            n,
            input: Zeroizing::new(input.to_vec()),
        }
    }

    /// Runs broadcast rounds between `parties` until everybody is done; `change` may alter a round's list.
    fn run(
        op: ThresholdOp,
        parties: &[u16],
        t: u16,
        n: u16,
        input: impl Fn(u16) -> Vec<u8>,
        change: impl Fn(usize, &mut Vec<u8>),
    ) -> Result<Vec<Vec<u8>>> {
        let (mut states, mut msgs) = (Vec::new(), Vec::new());
        for &p in parties {
            let (s, m) = Alg.start(
                &session(op, p, t, n, &input(p)),
                &mut Stream(u64::from(p) + 77),
            )?;
            states.push(s);
            msgs.push(m);
        }
        for round in 0.. {
            let mut list = Vec::new();
            for m in &msgs {
                list.extend_from_slice(&(m.len() as u32).to_be_bytes());
                list.extend_from_slice(m);
            }
            change(round, &mut list);
            let (mut next, mut done) = (Vec::new(), Vec::new());
            msgs.clear();
            for s in states {
                match s.step(&list)? {
                    ThresholdStep::Send(s, m) => {
                        next.push(s);
                        msgs.push(m);
                    }
                    ThresholdStep::Done(out, _) => done.push(out.to_vec()),
                }
            }
            if !done.is_empty() {
                assert!(next.is_empty());
                return Ok(done);
            }
            states = next;
        }
        unreachable!()
    }

    #[test]
    fn dkg_gives_shares_of_one_key() {
        for (t, n) in [(2u16, 3u16), (3, 5)] {
            let all: Vec<u16> = (1..=n).collect();
            let keep = |_: usize, _: &mut Vec<u8>| {};
            let shares = run(ThresholdOp::Dkg, &all, t, n, |_| Vec::new(), keep).unwrap();
            let shares: Vec<Share> = shares
                .iter()
                .map(|s| Share::from_bytes(s, SHARE).unwrap())
                .collect();
            let key = Alg.combine(&shares[..usize::from(t)]).unwrap();
            assert_eq!(key, Alg.combine(&shares[1..]).unwrap());
            let public = RistrettoPoint::mul_base(&scalar(&key).unwrap());
            assert_eq!(enc(&public)[..], shares[0].as_bytes()[35..67]);
            for round in 0..2 {
                let spoil = |r: usize, list: &mut Vec<u8>| {
                    if r == round {
                        let end = list.len() - 1;
                        list[end] ^= 1;
                    }
                };
                assert!(run(ThresholdOp::Dkg, &all, t, n, |_| Vec::new(), spoil).is_err());
            }
        }
    }
}
