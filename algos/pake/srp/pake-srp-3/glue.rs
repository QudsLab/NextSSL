//! SRP-3 with SHA-1 and SHA_Interleave over the 2048-bit group of RFC 5054. The scheme steps follow the specification;
//! the big-number or group arithmetic is the crate named in algo.toml. The context is the user name. The responder
//! makes salt and verifier from the password at the start (the interface has no registration); a real server stores
//! them. Public values are hashed with the full length of the modulus. Superseded by SRP-6a: an active attacker can
//! test two passwords per run.

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use sha1::{Digest, Sha1};

/// Length of the shared secret.
const SS: usize = 40;
const PW: Len = Len::range(1, 1024);
const CONTEXT: usize = 1024;

type Num = BoxedMontyForm;

/// Numbers modulo an odd modulus, with constant-time arithmetic.
#[derive(Clone)]
struct Ring {
    params: BoxedMontyParams,
    len: usize,
}

impl Ring {
    fn new(modulus: &[u8]) -> Result<Ring> {
        let m = Odd::new(BoxedUint::from_be_slice_vartime(modulus));
        let m = Option::from(m).ok_or(Error::Backend("even modulus"))?;
        Ok(Ring {
            params: BoxedMontyParams::new(m),
            len: modulus.len(),
        })
    }

    fn uint(&self, b: &[u8]) -> BoxedUint {
        BoxedUint::from_be_slice_truncated(b, self.params.bits_precision())
    }

    /// A big-endian byte string of any length modulo the modulus.
    fn num(&self, b: &[u8]) -> Num {
        let shift = Num::new(self.uint(&[1, 0, 0, 0, 0, 0, 0, 0, 0]), &self.params);
        b.rchunks(8).rev().fold(Num::zero(&self.params), |v, c| {
            v * &shift + Num::new(self.uint(c), &self.params)
        })
    }

    /// Big-endian with the length of the modulus.
    fn bytes(&self, n: &Num) -> Zeroizing<Vec<u8>> {
        let b = Zeroizing::new(n.retrieve().to_be_bytes().to_vec());
        Zeroizing::new(b[b.len() - self.len..].to_vec())
    }

    fn pow(&self, n: &Num, e: &[u8]) -> Num {
        n.pow(&BoxedUint::from_be_slice_vartime(e))
    }
}

/// The 2048-bit group of RFC 5054; the generator is 2.
const N: &[u8] = &[
    0xac, 0x6b, 0xdb, 0x41, 0x32, 0x4a, 0x9a, 0x9b, 0xf1, 0x66, 0xde, 0x5e, 0x13, 0x89, 0x58, 0x2f,
    0xaf, 0x72, 0xb6, 0x65, 0x19, 0x87, 0xee, 0x07, 0xfc, 0x31, 0x92, 0x94, 0x3d, 0xb5, 0x60, 0x50,
    0xa3, 0x73, 0x29, 0xcb, 0xb4, 0xa0, 0x99, 0xed, 0x81, 0x93, 0xe0, 0x75, 0x77, 0x67, 0xa1, 0x3d,
    0xd5, 0x23, 0x12, 0xab, 0x4b, 0x03, 0x31, 0x0d, 0xcd, 0x7f, 0x48, 0xa9, 0xda, 0x04, 0xfd, 0x50,
    0xe8, 0x08, 0x39, 0x69, 0xed, 0xb7, 0x67, 0xb0, 0xcf, 0x60, 0x95, 0x17, 0x9a, 0x16, 0x3a, 0xb3,
    0x66, 0x1a, 0x05, 0xfb, 0xd5, 0xfa, 0xaa, 0xe8, 0x29, 0x18, 0xa9, 0x96, 0x2f, 0x0b, 0x93, 0xb8,
    0x55, 0xf9, 0x79, 0x93, 0xec, 0x97, 0x5e, 0xea, 0xa8, 0x0d, 0x74, 0x0a, 0xdb, 0xf4, 0xff, 0x74,
    0x73, 0x59, 0xd0, 0x41, 0xd5, 0xc3, 0x3e, 0xa7, 0x1d, 0x28, 0x1e, 0x44, 0x6b, 0x14, 0x77, 0x3b,
    0xca, 0x97, 0xb4, 0x3a, 0x23, 0xfb, 0x80, 0x16, 0x76, 0xbd, 0x20, 0x7a, 0x43, 0x6c, 0x64, 0x81,
    0xf1, 0xd2, 0xb9, 0x07, 0x87, 0x17, 0x46, 0x1a, 0x5b, 0x9d, 0x32, 0xe6, 0x88, 0xf8, 0x77, 0x48,
    0x54, 0x45, 0x23, 0xb5, 0x24, 0xb0, 0xd5, 0x7d, 0x5e, 0xa7, 0x7a, 0x27, 0x75, 0xd2, 0xec, 0xfa,
    0x03, 0x2c, 0xfb, 0xdb, 0xf5, 0x2f, 0xb3, 0x78, 0x61, 0x60, 0x27, 0x90, 0x04, 0xe5, 0x7a, 0xe6,
    0xaf, 0x87, 0x4e, 0x73, 0x03, 0xce, 0x53, 0x29, 0x9c, 0xcc, 0x04, 0x1c, 0x7b, 0xc3, 0x08, 0xd8,
    0x2a, 0x56, 0x98, 0xf3, 0xa8, 0xd0, 0xc3, 0x82, 0x71, 0xae, 0x35, 0xf8, 0xe9, 0xdb, 0xfb, 0xb6,
    0x94, 0xb5, 0xc8, 0x03, 0xd8, 0x9f, 0x7a, 0xe4, 0x35, 0xde, 0x23, 0x6d, 0x52, 0x5f, 0x54, 0x75,
    0x9b, 0x65, 0xe3, 0x72, 0xfc, 0xd6, 0x8e, 0xf2, 0x0f, 0xa7, 0x11, 0x1f, 0x9e, 0x4a, 0xff, 0x73,
];
const G: u8 = 2;
/// Length of a public value.
const PUB: usize = 256;
const SALT: usize = 16;

fn hash(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut h = Sha1::new();
    parts.iter().for_each(|p| h.update(p));
    Zeroizing::new(h.finalize().to_vec())
}

/// The private key: H(salt || H(user ":" password)).
fn private(salt: &[u8], user: &[u8], pw: &[u8]) -> Zeroizing<Vec<u8>> {
    hash(&[salt, &hash(&[user, b":", pw])])
}

/// The multiplier k of the verifier.
fn multiplier(n: &Ring) -> Num {
    n.num(&[1])
}

/// The scrambling parameter.
fn scramble(b: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(hash(&[b])[..4].to_vec())
}

/// The session key.
fn session(s: &[u8]) -> Zeroizing<Vec<u8>> {
    // SHA_Interleave of RFC 2945
    let zeros = s.iter().take_while(|b| **b == 0).count();
    let s = &s[zeros + (s.len() - zeros) % 2..];
    let half = |i: usize| {
        hash(&[&Zeroizing::new(
            s[i..].iter().step_by(2).copied().collect::<Vec<u8>>(),
        )])
    };
    let (a, b) = (half(0), half(1));
    Zeroizing::new(a.iter().zip(b.iter()).flat_map(|(a, b)| [*a, *b]).collect())
}

/// M1, the proof of the client.
fn proof(user: &[u8], salt: &[u8], a: &[u8], b: &[u8], k: &[u8]) -> Zeroizing<Vec<u8>> {
    let x: Vec<u8> = hash(&[N])
        .iter()
        .zip(hash(&[&[G]]).iter())
        .map(|(a, b)| a ^ b)
        .collect();
    hash(&[&x, &hash(&[user]), salt, a, b, k])
}

/// A public value of the peer, not 0 modulo N.
fn public(n: &Ring, b: &[u8]) -> Result<Num> {
    let v = n.num(b);
    if b >= N || v == Num::zero(&n.params) {
        return Err(Error::ProtocolAborted("invalid public value"));
    }
    Ok(v)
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
        let n = Ring::new(N)?;
        let (user, pw) = (context.to_vec(), Zeroizing::new(password.to_vec()));
        let mut own = Zeroizing::new([0u8; 32]);
        rng.fill(&mut own[..])?;
        let g = n.num(&[G]);
        if matches!(role, PakeRole::Initiator) {
            let a = n.bytes(&n.pow(&g, &own[..])).to_vec();
            return Ok((
                wait({
                    let a = a.clone();
                    move |m| {
                        Len::fixed(SALT + PUB).check("message", m.len())?;
                        let (salt, m) = m.split_at(SALT);
                        let b = public(&n, m)?;
                        let u = scramble(m);
                        check(u.iter().any(|b| *b != 0))?;
                        let x = private(salt, &user, &pw);
                        // S = (B - k g^x) ^ (a + u x)
                        let base = b - multiplier(&n) * n.pow(&g, &x);
                        let s = n.pow(&base, &own[..]) * n.pow(&n.pow(&base, &u), &x);
                        let k = session(&n.bytes(&s));
                        let m1 = proof(&user, salt, &a, m, &k);
                        let expected = hash(&[&a, &m1, &k]);
                        send(m1.to_vec(), move |m| {
                            check(nextssl_core::ct_eq(m, &expected))?;
                            done(&k, None)
                        })
                    }
                }),
                a,
            ));
        }
        let mut salt = [0; SALT];
        rng.fill(&mut salt)?;
        let v = n.pow(&g, &private(&salt, &user, &pw));
        let waiting = wait(move |a| {
            Len::fixed(PUB).check("message", a.len())?;
            let client = public(&n, a)?;
            let b = n
                .bytes(&(multiplier(&n) * &v + n.pow(&g, &own[..])))
                .to_vec();
            public(&n, &b)?;
            let u = scramble(&b);
            // S = (A v^u) ^ b
            let s = n.pow(&(client * n.pow(&v, &u)), &own[..]);
            let k = session(&n.bytes(&s));
            let m1 = proof(&user, &salt, a, &b, &k);
            let m2 = hash(&[a, &m1, &k]);
            send([&salt[..], &b].concat(), move |m| {
                check(nextssl_core::ct_eq(m, &m1))?;
                done(&k, Some(m2.to_vec()))
            })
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
}
