//! Threshold Ed25519 signature: the output verifies as a plain Ed25519 signature. The scheme steps follow
//! ZenGo-X/multi-party-eddsa commit f5e825121c7f, src/protocols/thresholdsig (idea; the code is written from the
//! papers); the big-number or group arithmetic is the crate named in algo.toml. Group: edwards25519, hash: SHA-512. The
//! secret is a scalar: 32 bytes little-endian below the group order. Operation Sign: input `u32be(share_len) || share
//! || message`, three rounds between at least t parties (commitment to the nonce, nonce, signature share), output `R ||
//! s`. A round message is `u16be(party) || payload`; `step` takes the list of `u32be(len) || message` of all signers.

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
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
const LABEL: &[u8] = b"nextssl-thr-tcdsa-ed25519-v1";
const MAX_N: usize = 32;
const SHARE: Len = Len::range(3, 1 << 16);

/// The challenge of Ed25519: SHA-512 of R, the key and the message.
fn ed25519_hash(key: &[u8], r: &[u8], msg: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(
        &Sha512::new()
            .chain_update(r)
            .chain_update(key)
            .chain_update(msg)
            .finalize()
            .into(),
    )
}

/// Verifies `R || s` under the group key.
pub fn verify(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let x = point(key)?;
    Len::fixed(64).check("sig", sig.len())?;
    let (Ok(r), Ok(s)) = (point(&sig[..32]), scalar(&sig[32..])) else {
        return Ok(false);
    };
    Ok(EdwardsPoint::mul_base(&s) == r + x * ed25519_hash(key, &sig[..32], msg))
}

/// Decodes a group element (canonical encodings only).
fn point(b: &[u8]) -> Result<EdwardsPoint> {
    CompressedEdwardsY::from_slice(b)
        .ok()
        .and_then(|p| p.decompress().filter(EdwardsPoint::is_torsion_free))
        .ok_or(Error::InvalidInput("not a ristretto255 element"))
}
fn enc(p: &EdwardsPoint) -> [u8; 32] {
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
fn evaluate_points(a: &[EdwardsPoint], x: u16) -> EdwardsPoint {
    let zero = EdwardsPoint::identity();
    a.iter().rev().fold(zero, |v, a| v * Scalar::from(x) + a)
}

fn points(b: &[u8]) -> Result<Vec<EdwardsPoint>> {
    b.chunks(32).map(point).collect()
}

fn enc_all(p: &[EdwardsPoint]) -> Vec<u8> {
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

/// Splits `u32be(share_len) || share || message`.
fn sign_input(b: &[u8]) -> Result<(&[u8], &[u8])> {
    let bad = Error::InvalidInput("sign input: expected u32be(share_len) || share || message");
    let Some((l, b)) = b.split_first_chunk::<4>() else {
        return Err(bad);
    };
    let l = u32::from_be_bytes(*l) as usize;
    if l > b.len() {
        return Err(bad);
    }
    Ok(b.split_at(l))
}

fn sign(session: &ThresholdSession, rng: &mut dyn EntropySource) -> Result<Started> {
    let (t, n, party) = (usize::from(session.t), session.n, session.party);
    let (share, text) = sign_input(&session.input)?;
    if share.len() != 35 + 32 * t || share[..3] != [t as u8, n as u8, party as u8] {
        return Err(Error::InvalidInput("the share does not fit the session"));
    }
    let (x, a) = (scalar(&share[3..35])?, points(&share[35..])?);
    if EdwardsPoint::mul_base(&x) != evaluate_points(&a, party) {
        return Err(Error::InvalidInput(
            "the share does not fit its commitments",
        ));
    }
    let text = text.to_vec();
    let k = draw(rng)?;
    let r = enc(&EdwardsPoint::mul_base(&k));
    let com = challenge(&[b"commit", &r]).to_bytes();
    let state = Round(move |msg: &[u8]| {
        let coms = records(msg, n, 32)?;
        own(&coms, party, &com)?;
        if coms.len() < t {
            return Err(Error::InvalidInput("fewer signers than the threshold"));
        }
        let last = Round(move |msg: &[u8]| {
            let rs = records(msg, n, 32)?;
            own(&rs, party, &r)?;
            let mut nonces = Vec::new();
            for (id, com) in &coms {
                let r = rs
                    .get(id)
                    .ok_or(Error::InvalidInput("a signer of round 1 is missing"))?;
                if challenge(&[b"commit", r]).to_bytes()[..] != com[..] {
                    return Err(Error::ProtocolAborted(
                        "a nonce does not fit its commitment",
                    ));
                }
                nonces.push(point(r)?);
            }
            let ids: Vec<u16> = coms.keys().copied().collect();
            let lambda = interpolate(&ids);
            let (sum, key) = (enc(&nonces.iter().sum::<EdwardsPoint>()), enc(&a[0]));
            let c = ed25519_hash(&key, &sum, &text);
            let at = ids
                .iter()
                .position(|i| *i == party)
                .ok_or(Error::Backend("own index"))?;
            let s = (k + c * lambda[at] * x).to_bytes();
            let end = Round(move |msg: &[u8]| {
                let r = records(msg, n, 32)?;
                own(&r, party, &s)?;
                let mut total = Scalar::ZERO;
                for ((id, l), nonce) in ids.iter().zip(&lambda).zip(&nonces) {
                    let s = r
                        .get(id)
                        .ok_or(Error::InvalidInput("a signer of round 1 is missing"))?;
                    let s = scalar(s)?;
                    if EdwardsPoint::mul_base(&s) != nonce + evaluate_points(&a, *id) * (c * l) {
                        return Err(Error::ProtocolAborted("a signature share is wrong"));
                    }
                    total += s;
                }
                Ok(ThresholdStep::Done(
                    Zeroizing::new([sum, total.to_bytes()].concat()),
                    None,
                ))
            });
            Ok(ThresholdStep::Send(Box::new(end), message(party, &s)))
        });
        Ok(ThresholdStep::Send(Box::new(last), message(party, &r)))
    });
    Ok((Box::new(state), message(party, &com)))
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
        let c: Vec<_> = a.iter().map(EdwardsPoint::mul_base).collect();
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
            if b[32..] != **commitments || EdwardsPoint::mul_base(&s) != evaluate_points(&c, *i) {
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
            ThresholdOp::Dkg => Err(Error::Unsupported),
            ThresholdOp::Sign => sign(session, rng),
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

    fn input(share: &[u8], msg: &[u8]) -> Vec<u8> {
        [&(share.len() as u32).to_be_bytes()[..], share, msg].concat()
    }

    #[test]
    fn any_signers() {
        let keep = |_: usize, _: &mut Vec<u8>| {};
        let shares = Alg.split(&[5; 32], 3, 5, &mut Stream(9)).unwrap();
        let put = |p: u16| input(shares[usize::from(p) - 1].as_bytes(), b"text");
        let key = enc(&EdwardsPoint::mul_base(&scalar(&[5; 32]).unwrap()));
        for who in [&[1u16, 2, 3][..], &[2, 4, 5], &[1, 2, 3, 4, 5]] {
            let sigs = run(ThresholdOp::Sign, who, 3, 5, put, keep).unwrap();
            assert!(sigs.iter().all(|s| *s == sigs[0]));
            assert!(verify(&key, b"text", &sigs[0]).unwrap());
            assert!(!verify(&key, b"texT", &sigs[0]).unwrap());
            for round in 0..3 {
                let spoil = |r: usize, list: &mut Vec<u8>| {
                    if r == round {
                        list[8] ^= 1;
                    }
                };
                assert!(run(ThresholdOp::Sign, who, 3, 5, put, spoil).is_err());
            }
        }
        assert!(run(ThresholdOp::Sign, &[1, 2], 3, 5, put, keep).is_err());
    }

    /// A signature made by OpenSSL (Ed25519, private key 00..1f) is accepted by the same verifier.
    #[test]
    fn plain_ed25519() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let (key, sig) = (hex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"), hex("422ef70e9d7a086bd170caca163fa9bcb15f1198a96be404adb773f52d943bd87c7c96611b65e54874ac467f6e324796bcbe8942b6e0fb6f157658620401ee05"));
        assert!(verify(&key, b"text", &sig).unwrap());
        assert!(!verify(&key, b"texT", &sig).unwrap());
    }
}
