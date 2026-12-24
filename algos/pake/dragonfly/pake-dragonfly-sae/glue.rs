//! SAE (WPA3) with hash to element over P-256 (group 19). The scheme steps follow wpa_supplicant 2.11,
//! src/common/sae.c; the big-number or group arithmetic is the crate named in algo.toml. The context is the SSID, the
//! parameters are the password identifier and the MAC addresses of the two sides. The shared secret is the PMK. Only
//! group 19; no anti-clogging tokens and no rejected groups.

use hash2curve::MapToCurve;
use hmac::{Hmac, KeyInit, Mac};
use nextssl_core::Zeroize;
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use p256::elliptic_curve::array::Array;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::elliptic_curve::PrimeField;
use p256::{AffinePoint, NistP256, ProjectivePoint, Scalar, Sec1Point};
use sha2::Sha256;

/// Length of the shared secret.
const SS: usize = 32;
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

/// Element of the password, the identifier and the network name (hash to element).
fn password_element(ssid: &[u8], pw: &[u8], identifier: &[u8]) -> Result<ProjectivePoint> {
    let seed = hmac(ssid, &[pw, identifier])?;
    let mut pt = ProjectivePoint::IDENTITY;
    for label in [b"SAE Hash to Element u1 P1", b"SAE Hash to Element u2 P2"] {
        let a = hmac(&seed, &[label, &[1]])?;
        let b = hmac(&seed, &[&a, label, &[2]])?;
        let mut u = Array::<u8, <NistP256 as MapToCurve>::Length>::default();
        u[..32].copy_from_slice(&a);
        u[32..].copy_from_slice(&b[..16]);
        pt += NistP256::map_to_curve(<NistP256 as MapToCurve>::FieldElement::reduce(&u));
        u.zeroize();
    }
    Ok(pt)
}

/// The element for this pair of addresses.
fn session_element(pt: &ProjectivePoint, one: &[u8], two: &[u8]) -> Result<ProjectivePoint> {
    let v = hmac(&[0; 32], &[one.max(two), one.min(two)])?;
    // v mod (q - 1) + 1
    let below = Option::<Scalar>::from(Scalar::from_repr(
        std::array::from_fn::<u8, 32, _>(|i| v[i]).into(),
    ));
    let extra = if below.is_some_and(|s| s != -Scalar::ONE) {
        1u32
    } else {
        2
    };
    Ok(*pt * (num(&v) + Scalar::from(extra)))
}

/// The keys: KCK || PMK.
fn derive(k: &[u8], sum: &Scalar) -> Result<Zeroizing<Vec<u8>>> {
    let seed = hmac(&[0; 32], &[k])?;
    let mut out = Zeroizing::new(Vec::new());
    for i in 1..=2 {
        let block = hmac(
            &seed,
            &[
                &[i, 0],
                b"SAE KCK and PMK",
                &sum.to_repr(),
                &(512u16).to_le_bytes(),
            ],
        )?;
        out.extend_from_slice(&block);
    }
    Ok(out)
}

/// The counter of the confirm message.
const COUNTER: [u8; 2] = [1, 0];

fn confirm(kck: &[u8], from: (&Scalar, &[u8]), to: (&Scalar, &[u8])) -> Result<Vec<u8>> {
    let c = hmac(
        kck,
        &[&COUNTER, &from.0.to_repr(), from.1, &to.0.to_repr(), to.1],
    )?;
    Ok([&COUNTER, &c[..]].concat())
}

/// Group 19 in little-endian order.
const GROUP: [u8; 2] = [19, 0];
/// Length of a commit message.
const COMMIT: usize = 98;

fn commit_message(c: &Commit) -> Vec<u8> {
    [&GROUP, &c.scalar.to_repr()[..], &c.element].concat()
}

/// Keys, the own and the expected confirm message.
struct Session {
    keys: Zeroizing<Vec<u8>>,
    mine: Vec<u8>,
    theirs: Vec<u8>,
}

fn session(pwe: &ProjectivePoint, own: &Commit, msg: &[u8]) -> Result<Session> {
    if msg[..2] != GROUP {
        return Err(Error::ProtocolAborted("unsupported group"));
    }
    let p = peer(own, &msg[2..34], &msg[34..])?;
    let keys = derive(&common(pwe, own, &p)?, &(own.scalar + p.0))?;
    let (a, b) = ((&own.scalar, &own.element[..]), (&p.0, &msg[34..]));
    Ok(Session {
        mine: confirm(&keys[..32], a, b)?,
        theirs: confirm(&keys[..32], b, a)?,
        keys,
    })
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
    identifier: Vec<u8>,
    address_initiator: Vec<u8>,
    address_responder: Vec<u8>,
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
        let pt = password_element(context, password, &self.identifier)?;
        let pwe = session_element(&pt, &self.address_initiator, &self.address_responder)?;
        let private = number(rng)?;
        let own = commit(&pwe, private, &*number(rng)?)?;
        let first = commit_message(&own);
        if matches!(role, PakeRole::Initiator) {
            return Ok((
                wait(move |m| {
                    Len::fixed(COMMIT + 34).check("message", m.len())?;
                    let s = session(&pwe, &own, &m[..COMMIT])?;
                    check(nextssl_core::ct_eq(&m[COMMIT..], &s.theirs))?;
                    done(&s.keys[32..64], Some(s.mine))
                }),
                first,
            ));
        }
        let waiting = wait(move |m| {
            Len::fixed(COMMIT).check("message", m.len())?;
            let s = session(&pwe, &own, m)?;
            send([&first[..], &s.mine].concat(), move |m| {
                check(nextssl_core::ct_eq(m, &s.theirs))?;
                done(&s.keys[32..64], None)
            })
        });
        Ok((waiting, Vec::new()))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Pake>> {
    let identifier = params.opt_bytes("identifier")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("identifier", identifier.len(), 0, 65535)?;
    let address_initiator = params
        .opt_bytes("address_initiator")?
        .unwrap_or(b"\x02\0\0\0\0\x01")
        .to_vec();
    nextssl_core::check_len("address_initiator", address_initiator.len(), 6, 6)?;
    let address_responder = params
        .opt_bytes("address_responder")?
        .unwrap_or(b"\x02\0\0\0\0\x02")
        .to_vec();
    nextssl_core::check_len("address_responder", address_responder.len(), 6, 6)?;
    Ok(Box::new(Alg {
        identifier,
        address_initiator,
        address_responder,
    }))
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

    /// IEEE Std 802.11-2020, annex J.10: the element by hashing, and the keys of a run with known numbers.
    #[test]
    fn standard() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let h = |n: &str| unhex(&j["standard"][format!("{n}_hex")]);
        let pt = password_element(b"byteme", b"mekmitasdigoat", b"psk4internet").unwrap();
        assert_eq!(
            enc(&session_element(&pt, &h("address1"), &h("address2")).unwrap())[1..],
            h("pwe")
        );
        let (mask, local) = (num(&h("mask")), h("local_commit"));
        // that run used the older way to the element: take it out of the commit message
        let pwe = dec(&[&[4], &local[34..]].concat()).unwrap() * -mask.invert().unwrap();
        let own = commit(&pwe, Zeroizing::new(num(&h("rand"))), &mask).unwrap();
        assert_eq!(commit_message(&own), local);
        let s = session(&pwe, &own, &h("peer_commit")).unwrap();
        assert_eq!(s.keys[..32], h("kck"));
        assert_eq!(s.keys[32..], h("pmk"));
        assert!(session(&pwe, &own, &local).is_err());
    }
}
