//! J-PAKE over P-256 with SHA-256, as in TLS and Thread. The scheme steps follow Mbed TLS 3.6.2, library/ecjpake.c; the
//! big-number or group arithmetic is the crate named in algo.toml. The initiator is the client. The shared secret is
//! the premaster secret; there is no key confirmation in the protocol itself (TLS does it with Finished), so a wrong
//! password gives different secrets. The context must be empty.

use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::elliptic_curve::PrimeField;
use p256::{AffinePoint, ProjectivePoint, Scalar, Sec1Point};
use sha2::{Digest, Sha256};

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

fn hash(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    Zeroizing::new(h.finalize().to_vec())
}

/// Length of a public key with its proof: point, commitment and response, each with a length byte.
const KEY: usize = 66 + 66 + 33;

/// The names of the two sides in the proofs.
const NAMES: [&[u8]; 2] = [b"client", b"server"];

fn challenge(g: &ProjectivePoint, v: &[u8], x: &[u8], name: &[u8]) -> Scalar {
    let n = 65u32.to_be_bytes();
    num(&hash(&[
        &n,
        &enc(g),
        &n,
        v,
        &n,
        x,
        &(name.len() as u32).to_be_bytes(),
        name,
    ]))
}

/// The public key of `x` for the base `g` with a proof of knowledge.
fn write(g: &ProjectivePoint, x: &Scalar, v: &Scalar, name: &[u8]) -> Vec<u8> {
    let (public, commitment) = (enc(&(*g * x)), enc(&(*g * v)));
    let r = *v - *x * challenge(g, &commitment, &public, name);
    [&[65], &public[..], &[65], &commitment, &[32], &r.to_repr()].concat()
}

/// A public key with a valid proof.
fn read(g: &ProjectivePoint, m: &[u8], name: &[u8]) -> Result<ProjectivePoint> {
    Len::fixed(KEY).check("message", m.len())?;
    let (public, commitment, r) = (&m[1..66], &m[67..132], &m[133..]);
    if [m[0], m[66], m[132]] != [65, 65, 32] {
        return Err(Error::ProtocolAborted("malformed key"));
    }
    let (x, v) = (dec(public)?, dec(commitment)?);
    let r = Option::<Scalar>::from(Scalar::from_repr(
        std::array::from_fn::<u8, 32, _>(|i| r[i]).into(),
    ));
    let r = r.ok_or(Error::ProtocolAborted("malformed key"))?;
    if *g == ProjectivePoint::IDENTITY || *g * r + x * challenge(g, commitment, public, name) != v {
        return Err(Error::ProtocolAborted("the proof of knowledge is wrong"));
    }
    Ok(x)
}

/// Both keys of the first round.
fn read_two(m: &[u8], name: &[u8]) -> Result<[ProjectivePoint; 2]> {
    let g = ProjectivePoint::GENERATOR;
    Ok([read(&g, &m[..KEY], name)?, read(&g, &m[KEY..], name)?])
}

/// K = (B - X2 * x2 s) x2 with the second key pair of this side.
fn key(
    theirs: &ProjectivePoint,
    second: &ProjectivePoint,
    x2: &Scalar,
    s: &Scalar,
) -> Result<Zeroizing<Vec<u8>>> {
    Ok(hash(&[&partial(&((*theirs - *second * (*x2 * s)) * x2))?]))
}

/// The curve parameters in front of the second message of the server: a named curve, secp256r1.
const CURVE: [u8; 3] = [3, 0, 23];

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

struct Alg;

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
        let s = Zeroizing::new(num(password));
        if *s == Scalar::ZERO {
            return Err(Error::InvalidInput(
                "the password is 0 modulo the group order",
            ));
        }
        let side = usize::from(matches!(role, PakeRole::Responder));
        let (mine, theirs) = (NAMES[side], NAMES[1 - side]);
        let (x1, v1, x2, v2, v) = (
            number(rng)?,
            number(rng)?,
            number(rng)?,
            number(rng)?,
            number(rng)?,
        );
        let g = ProjectivePoint::GENERATOR;
        let own = [g * *x1, g * *x2];
        let round1 = [write(&g, &x1, &v1, mine), write(&g, &x2, &v2, mine)].concat();
        // the second round of this side: x2 s on the sum of the other three keys
        let round2 = move |p: &[ProjectivePoint; 2], s: &Scalar, x2: &Scalar| {
            write(&(p[0] + p[1] + own[0]), &(*x2 * s), &v, mine)
        };
        if side == 0 {
            return Ok((
                wait(move |m| {
                    Len::fixed(3 * KEY + 3).check("message", m.len())?;
                    let p = read_two(&m[..2 * KEY], theirs)?;
                    if m[2 * KEY..2 * KEY + 3] != CURVE {
                        return Err(Error::ProtocolAborted("unsupported curve"));
                    }
                    let b = read(&(own[0] + own[1] + p[0]), &m[2 * KEY + 3..], theirs)?;
                    done(&key(&b, &p[1], &x2, &s)?, Some(round2(&p, &s, &x2)))
                }),
                round1,
            ));
        }
        let waiting = wait(move |m| {
            Len::fixed(2 * KEY).check("message", m.len())?;
            let p = read_two(m, theirs)?;
            send(
                [&round1[..], &CURVE, &round2(&p, &s, &x2)].concat(),
                move |m| {
                    let b = read(&(own[0] + own[1] + p[0]), m, theirs)?;
                    done(&key(&b, &p[1], &x2, &s)?, None)
                },
            )
        });
        Ok((waiting, Vec::new()))
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn Pake>> {
    Ok(Box::new(Alg))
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

    /// The published messages with their known private keys.
    #[test]
    fn thread() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let h = |n: &str| unhex(&j["thread"][format!("{n}_hex")]);
        let s = num(&h("password"));
        let g = ProjectivePoint::GENERATOR;
        let (c, v) = (
            read_two(&h("cli_one"), NAMES[0]).unwrap(),
            read_two(&h("srv_one"), NAMES[1]).unwrap(),
        );
        assert_eq!(
            [c[0], c[1], v[0], v[1]],
            ["x1", "x2", "x3", "x4"].map(|n| g * num(&h(n)))
        );
        let two = h("srv_two");
        assert_eq!(two[..3], CURVE);
        let b = read(&(c[0] + c[1] + v[0]), &two[3..], NAMES[1]).unwrap();
        let a = read(&(v[0] + v[1] + c[0]), &h("cli_two"), NAMES[0]).unwrap();
        assert_eq!(key(&b, &v[1], &num(&h("x2")), &s).unwrap()[..], h("pms"));
        assert_eq!(key(&a, &c[1], &num(&h("x4")), &s).unwrap()[..], h("pms"));
    }
}
