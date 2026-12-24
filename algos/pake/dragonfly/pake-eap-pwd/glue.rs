//! EAP-pwd over P-256 (group 19) with SHA-256. The scheme steps follow wpa_supplicant 2.11,
//! src/eap_common/eap_pwd_common.c; the big-number or group arithmetic is the crate named in algo.toml. The initiator
//! is the EAP server and the context its identity; the parameter `identity` is that of the peer. The first message is
//! ciphersuite, token and commit in one. The shared secret is the MSK.

use hmac::{Hmac, KeyInit, Mac};
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::elliptic_curve::subtle::{Choice, CtOption};
use p256::elliptic_curve::PrimeField;
use p256::{AffinePoint, ProjectivePoint, Scalar, Sec1Point};
use sha2::{Digest, Sha256};

/// Length of the shared secret.
const SS: usize = 64;
const PW: Len = Len::range(1, 1024);
const CONTEXT: usize = 1024;

/// A big-endian byte string modulo the group order.
fn num(b: &[u8]) -> Scalar {
    let k = Scalar::from(256u32);
    b.iter()
        .fold(Scalar::ZERO, |v, b| v * k + Scalar::from(u32::from(*b)))
}

/// Random bytes of a private number: 16 more than the group order has.
const WIDE: usize = 48;

/// A private number, not 0.
fn number(rng: &mut dyn EntropySource) -> Result<Zeroizing<Scalar>> {
    let mut b = Zeroizing::new([0u8; WIDE]);
    rng.fill(&mut b[..])?;
    match num(&b[..]) {
        s if s == Scalar::ZERO => Err(Error::EntropyFailure("no usable number")),
        s => Ok(Zeroizing::new(s)),
    }
}

fn enc(p: &ProjectivePoint) -> Vec<u8> {
    p.to_affine().to_sec1_point(false).as_bytes().to_vec()
}

/// An uncompressed point of the curve, not the identity.
fn dec(b: &[u8]) -> Result<ProjectivePoint> {
    let p = Sec1Point::from_bytes(b)
        .ok()
        .filter(|p| b.len() == 65 && !p.is_identity());
    let p = p.and_then(|p| Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&p)));
    p.map(ProjectivePoint::from)
        .ok_or(Error::ProtocolAborted("invalid point"))
}

/// The x coordinate; the identity is an error.
fn partial(p: &ProjectivePoint) -> Result<Zeroizing<Vec<u8>>> {
    if *p == ProjectivePoint::IDENTITY {
        return Err(Error::ProtocolAborted("the shared point is the identity"));
    }
    Ok(Zeroizing::new(p.to_affine().x().to_vec()))
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>> {
    let mut m =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| Error::Backend("hmac"))?;
    parts.iter().for_each(|p| m.update(p));
    Ok(Zeroizing::new(m.finalize().into_bytes().to_vec()))
}

/// The own private number, the sum of it and a mask, and the masked password element.
struct Commit {
    private: Zeroizing<Scalar>,
    scalar: Scalar,
    element: Vec<u8>,
}

fn commit(pwe: &ProjectivePoint, private: Zeroizing<Scalar>, mask: &Scalar) -> Result<Commit> {
    let scalar = *private + mask;
    if scalar == Scalar::ZERO || scalar == Scalar::ONE {
        return Err(Error::EntropyFailure("no usable number"));
    }
    Ok(Commit {
        private,
        scalar,
        element: enc(&-(*pwe * mask))[1..].to_vec(),
    })
}

/// Scalar and element of the peer; its own values reflected are an error.
fn peer(own: &Commit, scalar: &[u8], element: &[u8]) -> Result<(Scalar, ProjectivePoint)> {
    let s = Option::<Scalar>::from(Scalar::from_repr(
        std::array::from_fn::<u8, 32, _>(|i| scalar[i]).into(),
    ));
    let s = s
        .filter(|s| *s != Scalar::ZERO && *s != Scalar::ONE)
        .ok_or(Error::ProtocolAborted("invalid scalar"))?;
    if s == own.scalar || element == own.element {
        return Err(Error::ProtocolAborted("reflected message"));
    }
    Ok((s, dec(&[&[4], element].concat())?))
}

/// The x coordinate of the common point.
fn common(
    pwe: &ProjectivePoint,
    own: &Commit,
    theirs: &(Scalar, ProjectivePoint),
) -> Result<Zeroizing<Vec<u8>>> {
    partial(&((*pwe * theirs.0 + theirs.1) * *own.private))
}

/// Group 19, random function 1, PRF 1.
const CIPHERSUITE: [u8; 4] = [0, 19, 1, 1];

/// The key derivation of RFC 5931, section 2.5.
fn kdf(key: &[u8], label: &[u8], n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let bits = (n as u16 * 8).to_be_bytes();
    let (mut out, mut last) = (Zeroizing::new(Vec::new()), Zeroizing::new(Vec::new()));
    for i in 1u16.. {
        last = hmac(key, &[&last, &i.to_be_bytes(), label, &bits])?;
        out.extend_from_slice(&last);
        if out.len() >= n {
            break;
        }
    }
    out.truncate(n);
    Ok(out)
}

fn hash(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    Zeroizing::new(h.finalize().to_vec())
}

/// The password element: always 40 rounds, the first point found counts.
fn password_element(
    token: &[u8],
    peer: &[u8],
    server: &[u8],
    pw: &[u8],
) -> Result<ProjectivePoint> {
    let mut found = CtOption::new(AffinePoint::IDENTITY, Choice::from(0));
    for i in 1..=40u8 {
        let seed = hash(&[token, peer, server, pw, &[i]]);
        let x = kdf(&seed, b"EAP-pwd Hunting And Pecking", 32)?;
        // the parity of the seed selects y
        let point = Zeroizing::new([&[2 | seed[31] & 1], &x[..]].concat());
        let point = Sec1Point::from_bytes(&point[..]).map_err(|_| Error::Backend("point"))?;
        let candidate: CtOption<AffinePoint> = AffinePoint::from_sec1_point(&point).into();
        found = found.or_else(|| candidate);
    }
    let p = Option::<AffinePoint>::from(found).ok_or(Error::Backend("no password element"))?;
    Ok(p.into())
}

/// Element and scalar as sent.
fn wire(c: &Commit) -> Vec<u8> {
    [&c.element[..], &c.scalar.to_repr()].concat()
}

/// The confirm value of the owner of the message `from`.
fn confirm(k: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    hash(&[k, from, to, &CIPHERSUITE]).to_vec()
}

/// The MSK.
fn export(k: &[u8], peer: (&[u8], &[u8]), server: (&[u8], &[u8])) -> Result<Zeroizing<Vec<u8>>> {
    let id = [
        &[52],
        &hash(&[&CIPHERSUITE, &peer.0[64..], &server.0[64..]])[..],
    ]
    .concat();
    let mut keys = kdf(&hash(&[k, peer.1, server.1]), &id, 128)?;
    keys.truncate(SS);
    Ok(keys)
}

/// The rest of a run, waiting for the next message.
type Next = Box<dyn FnOnce(&[u8]) -> Result<PakeStep> + Send>;
struct Wait(Next);

impl PakeState for Wait {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<PakeStep> {
        (self.0)(msg)
    }
}

fn wait(f: impl FnOnce(&[u8]) -> Result<PakeStep> + Send + 'static) -> Box<dyn PakeState> {
    Box::new(Wait(Box::new(f)))
}

fn send(
    m: Vec<u8>,
    f: impl FnOnce(&[u8]) -> Result<PakeStep> + Send + 'static,
) -> Result<PakeStep> {
    Ok(PakeStep::Send(wait(f), m))
}

fn done(key: &[u8], last: Option<Vec<u8>>) -> Result<PakeStep> {
    Ok(PakeStep::Done(
        SharedSecret::from_bytes(key, Len::fixed(SS))?,
        last,
    ))
}

fn check(ok: bool) -> Result<()> {
    if ok {
        return Ok(());
    }
    Err(Error::AuthenticationFailed)
}

struct Alg {
    identity: Vec<u8>,
}

impl Pake for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(PW),
            ss: Some(Len::fixed(SS)),
            ..Sizes::NONE
        }
    }

    fn start(
        &self,
        role: PakeRole,
        password: &[u8],
        context: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<(Box<dyn PakeState>, Vec<u8>)> {
        PW.check("password", password.len())?;
        nextssl_core::check_len("context", context.len(), 0, CONTEXT)?;
        let (id, server, pw) = (
            self.identity.clone(),
            context.to_vec(),
            Zeroizing::new(password.to_vec()),
        );
        let (private, mask) = (number(rng)?, number(rng)?);
        if matches!(role, PakeRole::Initiator) {
            let mut token = [0; 4];
            rng.fill(&mut token)?;
            let pwe = password_element(&token, &id, &server, &pw)?;
            let own = commit(&pwe, private, &mask)?;
            let first = [&CIPHERSUITE, &token[..], &wire(&own)].concat();
            return Ok((
                wait(move |m| {
                    Len::fixed(96).check("message", m.len())?;
                    let k = common(&pwe, &own, &peer(&own, &m[64..], &m[..64])?)?;
                    let (mine, theirs) = (confirm(&k, &wire(&own), m), confirm(&k, m, &wire(&own)));
                    let msk = export(&k, (m, &theirs), (&wire(&own), &mine))?;
                    send(mine, move |m| {
                        check(nextssl_core::ct_eq(m, &theirs))?;
                        done(&msk, None)
                    })
                }),
                first,
            ));
        }
        let waiting = wait(move |m| {
            Len::fixed(104).check("message", m.len())?;
            if m[..4] != CIPHERSUITE {
                return Err(Error::ProtocolAborted("unsupported ciphersuite"));
            }
            let (token, m) = (&m[4..8], &m[8..]);
            let pwe = password_element(token, &id, &server, &pw)?;
            let own = commit(&pwe, private, &mask)?;
            let k = common(&pwe, &own, &peer(&own, &m[64..], &m[..64])?)?;
            let (mine, theirs) = (confirm(&k, &wire(&own), m), confirm(&k, m, &wire(&own)));
            let msk = export(&k, (&wire(&own), &mine), (m, &theirs))?;
            send(wire(&own), move |m| {
                check(nextssl_core::ct_eq(m, &theirs))?;
                done(&msk, Some(mine))
            })
        });
        Ok((waiting, Vec::new()))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Pake>> {
    let identity = params.opt_bytes("identity")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("identity", identity.len(), 0, 65535)?;
    Ok(Box::new(Alg { identity }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Value;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Random bytes from a list.
    struct Feed(Vec<u8>);

    impl EntropySource for Feed {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            assert!(
                self.0.len() >= out.len(),
                "{} random bytes are missing",
                out.len()
            );
            out.copy_from_slice(&self.0.drain(..out.len()).collect::<Vec<_>>());
            Ok(())
        }
    }

    type Outcome = Result<(Vec<Vec<u8>>, SharedSecret, SharedSecret)>;

    /// One run; `spoil` changes one bit of one message.
    fn run(v: &serde_json::Value, passwords: [&[u8]; 2], spoil: Option<(usize, usize)>) -> Outcome {
        let h = |n: &str| unhex(&v[format!("{n}_hex")]);
        let start = |role, pw, side: &str| {
            let mut p = Params::new();
            for (k, x) in v[format!("params_{side}")]
                .as_object()
                .into_iter()
                .flatten()
            {
                p = match x.as_u64() {
                    Some(n) => p.with(k, Value::U32(n as u32)),
                    None => p.with(k, Value::Bytes(unhex(x))),
                };
            }
            let mut rng = Feed(h(&format!("rng_{side}")));
            let r = new(&p)?.start(role, pw, &h("context"), &mut rng)?;
            assert!(rng.0.is_empty(), "random bytes left");
            Ok(r)
        };
        let (a, mut msg) = start(PakeRole::Initiator, passwords[0], "a")?;
        let (b, none) = start(PakeRole::Responder, passwords[1], "b")?;
        assert!(none.is_empty());
        let mut states = [Some(a), Some(b)];
        let mut keys = [None, None];
        let mut messages = Vec::new();
        for turn in 1.. {
            messages.push(msg.clone());
            if let Some((_, bit)) = spoil.filter(|s| s.0 + 1 == turn) {
                let at = bit / 8 % msg.len();
                msg[at] ^= 1 << (bit % 8);
            }
            let me = turn % 2;
            match states[me].take().unwrap().step(&msg)? {
                PakeStep::Send(s, m) => {
                    states[me] = Some(s);
                    msg = m;
                }
                PakeStep::Done(k, last) => {
                    keys[me] = Some(k);
                    match last {
                        Some(m) => msg = m,
                        None => break,
                    }
                }
            }
        }
        let [a, b] = keys;
        Ok((messages, a.unwrap(), b.unwrap()))
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[format!("{n}_hex")]);
            let pw = h("password");
            let (m, a, b) = run(v, [&pw, &pw], None).unwrap();
            let want: Vec<Vec<u8>> = v["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(unhex)
                .collect();
            for (i, (m, w)) in m.iter().zip(&want).enumerate() {
                assert_eq!(m, w, "{} message {i}", v["id"]);
            }
            assert_eq!(m.len(), want.len());
            assert_eq!(a.as_bytes(), h("ss"), "{}", v["id"]);
            assert_eq!(a, b);
            let other = [&pw[..], b"!"].concat();
            for p in [[&other[..], &pw], [&pw, &other]] {
                assert!(run(v, p, None).map_or(true, |(_, a, b)| a != b));
            }
            for (i, m) in m.iter().enumerate() {
                for bit in [7, m.len() * 4 + 1, m.len() * 8 - 8] {
                    let r = run(v, [&pw, &pw], Some((i, bit)));
                    assert!(r.map_or(true, |(_, a, b)| a != b), "message {i} bit {bit}");
                }
            }
        }
    }
}
