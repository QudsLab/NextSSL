//! MuSig2 two-round multi-signature for BIP 340 keys (BIP 327). The scheme steps follow the reference implementation of
//! BIP 327 (bitcoin/bips, bip-0327/reference.py); the big-number or group arithmetic is the crate named in algo.toml.
//! All n parties sign (t = n). Operation Dkg: everybody makes a key pair and learns all public keys (check them over an
//! authenticated channel). Operation Sign: input `u32be(share_len) || share || message`, two rounds, output a BIP 340
//! signature under `group_key`.

use k256::elliptic_curve::group::GroupEncoding;
use k256::elliptic_curve::{ops::Reduce, PrimeField};
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use nextssl_core::{
    EntropySource, Error, Len, Params, Result, Threshold, ThresholdOp, ThresholdSession,
    ThresholdState, ThresholdStep, Zeroizing,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MAX_N: usize = 32;
/// The tagged hash of BIP 340.
fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let t = Sha256::digest(tag);
    let mut h = Sha256::new_with_prefix(t);
    h.update(t);
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// A tagged hash as a number modulo the group order.
fn hashed(tag: &str, parts: &[&[u8]]) -> Scalar {
    <Scalar as Reduce<FieldBytes>>::reduce(&tagged(tag, parts).into())
}

/// A compressed point, not the identity.
fn point(b: &[u8]) -> Result<ProjectivePoint> {
    let bad = Error::InvalidInput("not a point");
    let Ok(b) = <[u8; 33]>::try_from(b) else {
        return Err(bad);
    };
    match Option::<AffinePoint>::from(AffinePoint::from_bytes(&b.into())) {
        Some(p) if b[0] != 0 => Ok(p.into()),
        _ => Err(bad),
    }
}

/// The point with this x and an even y.
fn lift(x: &[u8]) -> Result<ProjectivePoint> {
    point(&[&[2], x].concat())
}

/// Compressed point; the identity is 33 zero bytes.
fn enc(p: &ProjectivePoint) -> [u8; 33] {
    p.to_affine().to_bytes().into()
}

/// A number below the group order, big-endian.
fn number(b: &[u8]) -> Result<Scalar> {
    let bad = Error::InvalidInput("not a number below the group order");
    let Ok(b) = <[u8; 32]>::try_from(b) else {
        return Err(bad);
    };
    Option::from(Scalar::from_repr(b.into())).ok_or(bad)
}

/// A private key: a number that is not zero.
fn secret(b: &[u8]) -> Result<Scalar> {
    match number(b)? {
        s if s == Scalar::ZERO => Err(Error::InvalidInput("the private key is zero")),
        s => Ok(s),
    }
}

/// 1 or -1: the sign that makes the y of an encoded point even.
fn flip(p: &[u8; 33]) -> Scalar {
    if p[0] == 3 {
        -Scalar::ONE
    } else {
        Scalar::ONE
    }
}

/// Verification of BIP 340.
pub fn schnorr_verify(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let p = lift(key)?;
    Len::fixed(64).check("sig", sig.len())?;
    let (Ok(r), Ok(s)) = (lift(&sig[..32]), number(&sig[32..])) else {
        return Ok(false);
    };
    let e = hashed("BIP0340/challenge", &[&sig[..32], key, msg]);
    Ok(ProjectivePoint::GENERATOR * s == r + p * e)
}

type Key = [u8; 33];
type Nonce = [u8; 66];

/// KeyAggContext: the aggregate key, the accumulated sign and the accumulated tweak.
pub struct Aggregate {
    key: Key,
    sign: Scalar,
    tweak: Scalar,
}

fn coefficient(keys: &[Key], key: &Key) -> Scalar {
    if keys.iter().find(|k| **k != keys[0]) == Some(key) {
        return Scalar::ONE;
    }
    hashed(
        "KeyAgg coefficient",
        &[&tagged("KeyAgg list", &[keys.as_flattened()]), key],
    )
}

/// KeyAgg and ApplyTweak: every tweak is applied to the plain or to the x-only key.
pub fn aggregate(keys: &[Key], tweaks: &[([u8; 32], bool)]) -> Result<Aggregate> {
    let mut q = ProjectivePoint::IDENTITY;
    for k in keys {
        q += point(k)? * coefficient(keys, k);
    }
    let (mut sign, mut tweak) = (Scalar::ONE, Scalar::ZERO);
    for (t, xonly) in tweaks {
        let g = if *xonly { flip(&enc(&q)) } else { Scalar::ONE };
        let t = number(t)?;
        q = q * g + ProjectivePoint::GENERATOR * t;
        (sign, tweak) = (g * sign, t + g * tweak);
        if q == ProjectivePoint::IDENTITY {
            return Err(Error::InvalidInput("the tweaked key is the identity"));
        }
    }
    Ok(Aggregate {
        key: enc(&q),
        sign,
        tweak,
    })
}

impl Aggregate {
    /// The public key that BIP 340 verifies with.
    pub fn x_only(&self) -> &[u8] {
        &self.key[1..]
    }
}

/// NonceGen with the random bytes given: the two secret nonces and the public nonce.
fn nonce_gen(
    rand: &[u8; 32],
    sk: &[u8],
    pk: &Key,
    q: &Aggregate,
    msg: &[u8],
    extra: &[u8],
) -> Result<(Zeroizing<[Scalar; 2]>, Nonce)> {
    let mut r = Zeroizing::new(tagged("MuSig/aux", &[rand]));
    r.iter_mut().zip(sk).for_each(|(r, s)| *r ^= s);
    let (m, e) = (
        (msg.len() as u64).to_be_bytes(),
        (extra.len() as u32).to_be_bytes(),
    );
    let k = |i| {
        hashed(
            "MuSig/nonce",
            &[
                &r[..],
                &[33],
                pk,
                &[32],
                q.x_only(),
                &[1],
                &m,
                msg,
                &e,
                extra,
                &[i],
            ],
        )
    };
    let k = Zeroizing::new([k(0), k(1)]);
    if k.contains(&Scalar::ZERO) {
        return Err(Error::EntropyFailure("zero nonce"));
    }
    let mut out = [0; 66];
    out.chunks_mut(33)
        .zip(&k[..])
        .for_each(|(o, k)| o.copy_from_slice(&enc(&(ProjectivePoint::GENERATOR * k))));
    Ok((k, out))
}

/// NonceAgg.
fn nonce_agg(nonces: &[Nonce]) -> Result<Nonce> {
    let mut sum = [ProjectivePoint::IDENTITY; 2];
    for n in nonces {
        sum[0] += point(&n[..33])?;
        sum[1] += point(&n[33..])?;
    }
    let mut out = [0; 66];
    out.chunks_mut(33)
        .zip(&sum)
        .for_each(|(o, s)| o.copy_from_slice(&enc(s)));
    Ok(out)
}

/// The values of a signing session: b, R and e.
struct Values(Scalar, Key, Scalar);

fn values(q: &Aggregate, nonce: &Nonce, msg: &[u8]) -> Result<Values> {
    let b = hashed("MuSig/noncecoef", &[nonce, q.x_only(), msg]);
    let part = |b: &[u8]| {
        if b == [0; 33] {
            Ok(ProjectivePoint::IDENTITY)
        } else {
            point(b)
        }
    };
    let mut r = part(&nonce[..33])? + part(&nonce[33..])? * b;
    if r == ProjectivePoint::IDENTITY {
        r = ProjectivePoint::GENERATOR;
    }
    let r = enc(&r);
    let e = hashed("BIP0340/challenge", &[&r[1..], q.x_only(), msg]);
    Ok(Values(b, r, e))
}

/// Sign: one partial signature. The secret nonces are consumed.
fn partial(
    k: Zeroizing<[Scalar; 2]>,
    sk: &Scalar,
    keys: &[Key],
    q: &Aggregate,
    v: &Values,
) -> Scalar {
    let pk = enc(&(ProjectivePoint::GENERATOR * sk));
    let d = flip(&q.key) * q.sign * sk;
    flip(&v.1) * (k[0] + v.0 * k[1]) + v.2 * coefficient(keys, &pk) * d
}

/// PartialSigVerify.
fn partial_verify(
    s: &Scalar,
    nonce: &Nonce,
    pk: &Key,
    keys: &[Key],
    q: &Aggregate,
    v: &Values,
) -> Result<bool> {
    let r = (point(&nonce[..33])? + point(&nonce[33..])? * v.0) * flip(&v.1);
    let f = v.2 * coefficient(keys, pk) * flip(&q.key) * q.sign;
    Ok(ProjectivePoint::GENERATOR * s == r + point(pk)? * f)
}

/// PartialSigAgg: the BIP 340 signature.
fn partial_agg(sum: Scalar, q: &Aggregate, v: &Values) -> Vec<u8> {
    let s = sum + v.2 * flip(&q.key) * q.tweak;
    [&v.1[1..], &s.to_bytes()[..]].concat()
}

/// The keys at the end of a share.
fn keys(b: &[u8]) -> Vec<Key> {
    b.chunks_exact(33)
        .map(|k| std::array::from_fn(|i| k[i]))
        .collect()
}

/// The aggregated public key (32 bytes, x only) of a share made by operation Dkg.
pub fn group_key(share: &[u8]) -> Result<Vec<u8>> {
    let k = share
        .get(35..)
        .ok_or(Error::InvalidInput("a share is too short"))?;
    Ok(aggregate(&keys(k), &[])?.x_only().to_vec())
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
    let (n, party) = (session.n, session.party);
    if session.t != n {
        return Err(Error::InvalidInput("all parties sign: t must be n"));
    }
    Len::fixed(0).check("input", session.input.len())?;
    let mut sk = Zeroizing::new([0u8; 32]);
    rng.fill(&mut sk[..])?;
    let pk = enc(&(ProjectivePoint::GENERATOR * secret(&sk[..])?));
    let state = Round(move |msg: &[u8]| {
        let r = records(msg, n, 33)?;
        own(&r, party, &pk)?;
        if r.len() != usize::from(n) {
            return Err(Error::InvalidInput("a public key is missing"));
        }
        let mut share = Zeroizing::new([&[n as u8, n as u8, party as u8], &sk[..]].concat());
        r.values().for_each(|k| share.extend_from_slice(k));
        aggregate(&keys(&share[35..]), &[])?;
        Ok(ThresholdStep::Done(share, None))
    });
    Ok((Box::new(state), message(party, &pk)))
}

fn sign(session: &ThresholdSession, rng: &mut dyn EntropySource) -> Result<Started> {
    let (n, party) = (session.n, session.party);
    let (share, text) = sign_input(&session.input)?;
    if session.t != n
        || share.len() != 35 + 33 * usize::from(n)
        || share[..3] != [n as u8, n as u8, party as u8]
    {
        return Err(Error::InvalidInput("the share does not fit the session"));
    }
    let (x, all) = (Zeroizing::new(secret(&share[3..35])?), keys(&share[35..]));
    let pk = all[usize::from(party) - 1];
    if enc(&(ProjectivePoint::GENERATOR * *x)) != pk {
        return Err(Error::InvalidInput("the share does not fit its public key"));
    }
    let q = aggregate(&all, &[])?;
    let mut r = Zeroizing::new([0u8; 32]);
    rng.fill(&mut r[..])?;
    let (k, nonce) = nonce_gen(&r, &share[3..35], &pk, &q, text, &[])?;
    let text = text.to_vec();
    let state = Round(move |msg: &[u8]| {
        let r = records(msg, n, 66)?;
        own(&r, party, &nonce)?;
        if r.len() != usize::from(n) {
            return Err(Error::InvalidInput("a nonce is missing"));
        }
        let nonces: Vec<Nonce> = r.values().map(|r| std::array::from_fn(|i| r[i])).collect();
        let v = values(&q, &nonce_agg(&nonces)?, &text)?;
        let s = partial(k, &x, &all, &q, &v).to_bytes();
        let end = Round(move |msg: &[u8]| {
            let r = records(msg, n, 32)?;
            own(&r, party, &s)?;
            if r.len() != usize::from(n) {
                return Err(Error::InvalidInput("a partial signature is missing"));
            }
            let mut sum = Scalar::ZERO;
            for ((s, nonce), pk) in r.values().zip(&nonces).zip(&all) {
                let s = number(s)?;
                if !partial_verify(&s, nonce, pk, &all, &q, &v)? {
                    return Err(Error::ProtocolAborted("a partial signature is wrong"));
                }
                sum += s;
            }
            Ok(ThresholdStep::Done(
                Zeroizing::new(partial_agg(sum, &q, &v)),
                None,
            ))
        });
        Ok(ThresholdStep::Send(Box::new(end), message(party, &s)))
    });
    Ok((Box::new(state), message(party, &nonce)))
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

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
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

    fn list<const N: usize>(v: &serde_json::Value) -> Vec<[u8; N]> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|k| unhex(k).try_into().unwrap())
            .collect()
    }

    /// The vectors of BIP 327.
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let tweaks = || -> Vec<([u8; 32], bool)> {
                let x = v["xonly"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_bool().unwrap());
                list(&v["tweaks_hex"]).into_iter().zip(x).collect()
            };
            let out = match v["op"].as_str().unwrap() {
                "key_agg" => aggregate(&list(&v["keys_hex"]), &[])
                    .unwrap()
                    .x_only()
                    .to_vec(),
                "key_agg_error" => {
                    assert!(
                        aggregate(&list(&v["keys_hex"]), &tweaks()).is_err(),
                        "{}",
                        v["id"]
                    );
                    continue;
                }
                "nonce_agg" => nonce_agg(&list(&v["nonces_hex"])).unwrap().to_vec(),
                "nonce_gen" => {
                    let mut key = [2; 33];
                    key[1..].copy_from_slice(&unhex(&v["aggpk_hex"]));
                    let q = Aggregate {
                        key,
                        sign: Scalar::ONE,
                        tweak: Scalar::ZERO,
                    };
                    let r = unhex(&v["rand_hex"]).try_into().unwrap();
                    let pk = unhex(&v["pk_hex"]).try_into().unwrap();
                    let (k, n) = nonce_gen(
                        &r,
                        &unhex(&v["sk_hex"]),
                        &pk,
                        &q,
                        &unhex(&v["msg_hex"]),
                        &unhex(&v["extra_hex"]),
                    )
                    .unwrap();
                    assert_eq!(
                        [&k[0].to_bytes()[..], &k[1].to_bytes(), &pk].concat(),
                        unhex(&v["secnonce_hex"])
                    );
                    n.to_vec()
                }
                op => {
                    let keys: Vec<Key> = list(&v["keys_hex"]);
                    let q = aggregate(&keys, &tweaks()).unwrap();
                    let msg = unhex(&v["msg_hex"]);
                    let val =
                        values(&q, &unhex(&v["nonce_hex"]).try_into().unwrap(), &msg).unwrap();
                    if op == "sign" {
                        let k = unhex(&v["secnonce_hex"]);
                        let k = [number(&k[..32]).unwrap(), number(&k[32..64]).unwrap()];
                        let mut nonce = [0; 66];
                        nonce.chunks_mut(33).zip(&k).for_each(|(o, k)| {
                            o.copy_from_slice(&enc(&(ProjectivePoint::GENERATOR * k)))
                        });
                        let sk = secret(&unhex(&v["sk_hex"])).unwrap();
                        let s = partial(Zeroizing::new(k), &sk, &keys, &q, &val);
                        let pk = &keys[v["signer"].as_u64().unwrap() as usize];
                        assert!(partial_verify(&s, &nonce, pk, &keys, &q, &val).unwrap());
                        s.to_bytes().to_vec()
                    } else {
                        let sum = list::<32>(&v["psigs_hex"])
                            .iter()
                            .map(|s| number(s).unwrap())
                            .sum();
                        let sig = partial_agg(sum, &q, &val);
                        assert!(schnorr_verify(q.x_only(), &msg, &sig).unwrap());
                        sig
                    }
                }
            };
            assert_eq!(out, unhex(&v["out_hex"]), "{}", v["id"]);
        }
    }

    #[test]
    fn all_sign() {
        let keep = |_: usize, _: &mut Vec<u8>| {};
        for n in 2..5u16 {
            let all: Vec<u16> = (1..=n).collect();
            let shares = run(ThresholdOp::Dkg, &all, n, n, |_| Vec::new(), keep).unwrap();
            let put = |p: u16| input(&shares[usize::from(p) - 1], b"text");
            let sigs = run(ThresholdOp::Sign, &all, n, n, put, keep).unwrap();
            assert!(sigs.iter().all(|s| *s == sigs[0]));
            let key = group_key(&shares[0]).unwrap();
            assert!(schnorr_verify(&key, b"text", &sigs[0]).unwrap());
            assert!(!schnorr_verify(&key, b"texT", &sigs[0]).unwrap());
            for round in 0..2 {
                let spoil = |r: usize, list: &mut Vec<u8>| {
                    if r == round {
                        list[20] ^= 1;
                    }
                };
                assert!(run(ThresholdOp::Sign, &all, n, n, put, spoil).is_err());
            }
        }
    }
}
