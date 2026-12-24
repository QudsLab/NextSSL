//! MuSig three-round multi-signature with key aggregation (Maxwell, Poelstra, Seurin, Wuille 2018). The scheme steps
//! follow JHUISI/charm commit bf613cc70f9d, charm/schemes/aggrsign_MuSig.py; the big-number or group arithmetic is the
//! crate named in algo.toml. Group: ristretto255, hash: SHA-512. All n parties sign (t = n). Operation Dkg: everybody
//! makes a key pair and learns all public keys; the output is the share. Operation Sign: input `u32be(share_len) ||
//! share || message`, three rounds (commitment to the nonce, nonce, signature share), output `R || s`. A round message
//! is `u16be(party) || payload`; `step` takes the list of `u32be(len) || message` of all parties.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use nextssl_core::{
    EntropySource, Error, Len, Params, Result, Threshold, ThresholdOp, ThresholdSession,
    ThresholdState, ThresholdStep, Zeroizing,
};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-thr-musig-v1";
const MAX_N: usize = 32;

/// A share: `n || party || secret || public keys of all parties`.
struct Key {
    x: Scalar,
    keys: Vec<u8>,
}

fn key(b: &[u8], party: u16, n: u16) -> Result<Key> {
    if b.len() != 34 + 32 * usize::from(n) || b[0] != n as u8 || b[1] != party as u8 {
        return Err(Error::InvalidInput(
            "the share belongs to another party or group",
        ));
    }
    let (x, keys) = (scalar(&b[2..34])?, b[34..].to_vec());
    if enc(&RistrettoPoint::mul_base(&x))[..]
        != keys[32 * (usize::from(party) - 1)..32 * usize::from(party)]
    {
        return Err(Error::InvalidInput(
            "the secret does not fit the public key",
        ));
    }
    Ok(Key { x, keys })
}

/// The coefficient of one public key in the aggregated key.
fn coefficient(keys: &[u8], key: &[u8]) -> Scalar {
    challenge(&[b"agg", keys, key])
}

/// The aggregated public key: the result verifies as a plain Schnorr signature under it.
pub fn aggregate(keys: &[u8]) -> Result<[u8; 32]> {
    let mut sum = RistrettoPoint::identity();
    for k in keys.chunks(32) {
        sum += point(k)? * coefficient(keys, k);
    }
    Ok(enc(&sum))
}

/// The factor of one key in the signature equation.
fn factor(keys: &[u8], key: &[u8], r: &[u8], msg: &[u8]) -> Result<Scalar> {
    Ok(challenge(&[b"sig", &aggregate(keys)?, r, msg]) * coefficient(keys, key))
}

/// Verifies `R || s` under the public keys of all parties (32 bytes each).
pub fn verify(keys: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    if keys.is_empty() || keys.len() % 32 != 0 {
        return Err(Error::InvalidInput("bad list of public keys"));
    }
    Len::fixed(64).check("sig", sig.len())?;
    let (Ok(r), Ok(s)) = (point(&sig[..32]), scalar(&sig[32..])) else {
        return Ok(false);
    };
    let mut right = r;
    for k in keys.chunks(32) {
        right += point(k)? * factor(keys, k, &sig[..32], msg)?;
    }
    Ok(RistrettoPoint::mul_base(&s) == right)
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

fn dkg(session: &ThresholdSession, rng: &mut dyn EntropySource) -> Result<Started> {
    if !session.input.is_empty() || session.t != session.n {
        return Err(Error::InvalidInput(
            "dkg takes no input, and all parties sign: t = n",
        ));
    }
    let (n, party) = (session.n, session.party);
    let x = draw(rng)?;
    let first = enc(&RistrettoPoint::mul_base(&x));
    let state = Round(move |msg: &[u8]| {
        let r = records(msg, n, 32)?;
        own(&r, party, &first)?;
        if r.len() != usize::from(n) {
            return Err(Error::InvalidInput("the message of every party is needed"));
        }
        let mut share = Zeroizing::new(vec![n as u8, party as u8]);
        share.extend_from_slice(&x.to_bytes());
        for k in r.values() {
            point(k)?;
            share.extend_from_slice(k);
        }
        Ok(ThresholdStep::Done(share, None))
    });
    Ok((Box::new(state), message(party, &first)))
}

fn sign(session: &ThresholdSession, rng: &mut dyn EntropySource) -> Result<Started> {
    let (n, party) = (session.n, session.party);
    let (share, text) = sign_input(&session.input)?;
    let Key { x, keys } = key(share, party, n)?;
    if session.t != n {
        return Err(Error::InvalidInput("all parties sign: t = n"));
    }
    let text = text.to_vec();
    let k = draw(rng)?;
    let r = enc(&RistrettoPoint::mul_base(&k));
    let com = challenge(&[b"commit", &r]).to_bytes();
    let state = Round(move |msg: &[u8]| {
        let coms = records(msg, n, 32)?;
        own(&coms, party, &com)?;
        if coms.len() != usize::from(n) {
            return Err(Error::InvalidInput("the message of every party is needed"));
        }
        let last = Round(move |msg: &[u8]| {
            let rs = records(msg, n, 32)?;
            own(&rs, party, &r)?;
            let mut sum = RistrettoPoint::identity();
            for (id, com) in &coms {
                let r = rs
                    .get(id)
                    .ok_or(Error::InvalidInput("the message of every party is needed"))?;
                if challenge(&[b"commit", r]).to_bytes()[..] != com[..] {
                    return Err(Error::ProtocolAborted(
                        "a nonce does not fit its commitment",
                    ));
                }
                sum += point(r)?;
            }
            let sum = enc(&sum);
            let own_key = enc(&RistrettoPoint::mul_base(&x));
            let s = (k + x * factor(&keys, &own_key, &sum, &text)?).to_bytes();
            let end = Round(move |msg: &[u8]| {
                let r = records(msg, n, 32)?;
                own(&r, party, &s)?;
                let mut total = Scalar::ZERO;
                for s in r.values() {
                    total += scalar(s)?;
                }
                let sig = [sum, total.to_bytes()].concat();
                if r.len() != usize::from(n) || !verify(&keys, &text, &sig)? {
                    return Err(Error::ProtocolAborted("a signature share is wrong"));
                }
                Ok(ThresholdStep::Done(Zeroizing::new(sig), None))
            });
            Ok(ThresholdStep::Send(Box::new(end), message(party, &s)))
        });
        Ok(ThresholdStep::Send(Box::new(last), message(party, &r)))
    });
    Ok((Box::new(state), message(party, &com)))
}

struct Alg;

impl Threshold for Alg {
    fn max_parties(&self) -> usize {
        MAX_N
    }

    fn start(&self, session: &ThresholdSession, rng: &mut dyn EntropySource) -> Result<Started> {
        nextssl_core::check_threshold(session.t.into(), session.n.into(), MAX_N)?;
        nextssl_core::check_party(session.party.into(), session.n.into())?;
        match session.op {
            ThresholdOp::Dkg => dkg(session, rng),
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
    fn keygen_and_sign() {
        for n in [1u16, 2, 5] {
            let all: Vec<u16> = (1..=n).collect();
            let keep = |_: usize, _: &mut Vec<u8>| {};
            let shares = run(ThresholdOp::Dkg, &all, n, n, |_| Vec::new(), keep).unwrap();
            let put = |p: u16| input(&shares[usize::from(p) - 1], b"text");
            let sigs = run(ThresholdOp::Sign, &all, n, n, put, keep).unwrap();
            assert!(sigs.iter().all(|s| *s == sigs[0]));
            let keys = &shares[0][34..];
            assert!(verify(keys, b"text", &sigs[0]).unwrap());
            assert!(!verify(keys, b"texT", &sigs[0]).unwrap());
            let mut bad = sigs[0].clone();
            bad[40] ^= 1;
            assert!(!verify(keys, b"text", &bad).unwrap());
            for round in 0..3 {
                let spoil = |r: usize, list: &mut Vec<u8>| {
                    if r == round {
                        list[8] ^= 1;
                    }
                };
                assert!(run(ThresholdOp::Sign, &all, n, n, put, spoil).is_err());
            }
        }
    }

    /// A signature made by the separate Python implementation.
    #[test]
    fn reference() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let keys = hex("c29920fdc819086a2408eb6cfe5da87612f566e85c7ed8eb79d6cfb2a969cb402e77f41100f8f05d4b574dcbdff59ec80c9033d68ca8d4c01c00cf6889d8d1248ef215f185557bcaa1ddbf984b533ffc354aec6df5b81b8588e4d33c4b3dbb62");
        let sig = hex("543eea3c9c3c8b660d0d2f8f5a08ff41dda69032f3db52843f2742aa14860d3581305355e10b25b35437ccbae9d4f8ba8cf830d659f272b97cad08e5e77d1b02");
        assert!(verify(&keys, b"reference message", &sig).unwrap());
    }
}
