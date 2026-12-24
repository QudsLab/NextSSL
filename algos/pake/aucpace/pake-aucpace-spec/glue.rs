//! AuCPace over ristretto255 with SHA-512 and PBKDF2-HMAC-SHA-512. The scheme steps follow RustCrypto/PAKEs, aucpace,
//! commit 0985565667cf689cfd2a5b23e0515b33c259bdf4; the big-number or group arithmetic is the crate named in algo.toml.
//! Hash inputs as in the reference crate; the context is the channel identifier. The password hash is PBKDF2 (the
//! reference leaves it open). The responder makes its long-term data at the start, because the interface has no
//! registration; a real server stores them.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::traits::IsIdentity;
use curve25519_dalek::Scalar;
use hmac::Hmac;
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use sha2::{Digest, Sha512};

/// Length of the shared secret.
const SS: usize = 64;
const PW: Len = Len::range(1, 1024);
const CONTEXT: usize = 1024;

/// H_n of the reference code: the number in front of the input.
fn hash(n: u32, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut h = Sha512::new_with_prefix(n.to_le_bytes());
    parts.iter().for_each(|p| h.update(p));
    Zeroizing::new(h.finalize().to_vec())
}

fn number(rng: &mut dyn EntropySource) -> Result<Zeroizing<Scalar>> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    match Scalar::from_bytes_mod_order_wide(&b) {
        s if s == Scalar::ZERO => Err(Error::EntropyFailure("no usable number")),
        s => Ok(Zeroizing::new(s)),
    }
}

/// A point that is not the identity.
fn dec(b: &[u8]) -> Result<RistrettoPoint> {
    let p = CompressedRistretto::from_slice(b)
        .ok()
        .and_then(|p| p.decompress());
    p.filter(|p| !p.is_identity())
        .ok_or(Error::ProtocolAborted("invalid point"))
}

/// The private number w of the password.
fn password_number(
    user: &[u8],
    pw: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<Scalar>> {
    let mut w = Zeroizing::new([0u8; 32]);
    let text = Zeroizing::new([user, b":", pw].concat());
    pbkdf2::pbkdf2::<Hmac<Sha512>>(&text, salt, iterations, &mut w[..])
        .map_err(|_| Error::Backend("pbkdf2"))?;
    Ok(Zeroizing::new(Scalar::from_bytes_mod_order(*w)))
}

/// The generator of the session.
fn generator(ssid: &[u8], secret: &RistrettoPoint, context: &[u8]) -> RistrettoPoint {
    let h = hash(1, &[ssid, secret.compress().as_bytes(), context]);
    RistrettoPoint::from_uniform_bytes(&std::array::from_fn(|i| h[i]))
}

/// The authenticators of server and client, and the session key.
fn finish(ssid: &[u8], common: &RistrettoPoint) -> [Zeroizing<Vec<u8>>; 3] {
    let k = hash(2, &[ssid, common.compress().as_bytes()]);
    [
        hash(3, &[ssid, &k]),
        hash(4, &[ssid, &k]),
        hash(5, &[ssid, &k]),
    ]
}

const NONCE: usize = 16;
const SALT: usize = 32;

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
    username: Vec<u8>,
    iterations: u32,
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
        let (user, pw, channel) = (
            self.username.clone(),
            Zeroizing::new(password.to_vec()),
            context.to_vec(),
        );
        let iterations = self.iterations;
        let mut nonce = [0; NONCE];
        rng.fill(&mut nonce)?;
        let own = number(rng)?;
        if matches!(role, PakeRole::Initiator) {
            let hello = [&nonce[..], &user].concat();
            return Ok((
                wait(move |m| {
                    Len::fixed(NONCE + 32 + SALT).check("message", m.len())?;
                    let ssid = hash(0, &[&m[..NONCE], &nonce]);
                    let x = dec(&m[NONCE..NONCE + 32])?;
                    let w = password_number(&user, &pw, &m[NONCE + 32..], iterations)?;
                    let g = generator(&ssid, &(x * *w), &channel);
                    send((g * *own).compress().to_bytes().to_vec(), move |m| {
                        let [server, client, key] = finish(&ssid, &(dec(m)? * *own));
                        send(client.to_vec(), move |m| {
                            check(nextssl_core::ct_eq(m, &server))?;
                            done(&key, None)
                        })
                    })
                }),
                hello,
            ));
        }
        // the long-term data of the server: verifier W = w B and key pair (x, X)
        let mut salt = [0; SALT];
        rng.fill(&mut salt)?;
        let x = number(rng)?;
        let verifier = RistrettoPoint::mul_base(&*password_number(&user, &pw, &salt, iterations)?);
        let waiting = wait(move |m| {
            Len::range(NONCE, NONCE + (1 << 16)).check("message", m.len())?;
            check(m[NONCE..] == user)?;
            let ssid = hash(0, &[&nonce, &m[..NONCE]]);
            let g = generator(&ssid, &(verifier * *x), &channel);
            send(
                [
                    &nonce[..],
                    RistrettoPoint::mul_base(&x).compress().as_bytes(),
                    &salt,
                ]
                .concat(),
                move |m| {
                    let [server, client, key] = finish(&ssid, &(dec(m)? * *own));
                    send((g * *own).compress().to_bytes().to_vec(), move |m| {
                        check(nextssl_core::ct_eq(m, &client))?;
                        done(&key, Some(server.to_vec()))
                    })
                },
            )
        });
        Ok((waiting, Vec::new()))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Pake>> {
    let username = params.opt_bytes("username")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("username", username.len(), 0, 65535)?;
    let iterations = params.opt_u32("iterations")?.unwrap_or(210_000);
    nextssl_core::check_len("iterations", iterations as usize, 1, 10_000_000)?;
    Ok(Box::new(Alg {
        username,
        iterations,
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
}
