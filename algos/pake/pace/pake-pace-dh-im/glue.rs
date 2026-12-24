//! PACE DH-IM over the 1024-bit group of RFC 5114 with AES-128. The scheme steps follow the ICAO document; the
//! big-number or group arithmetic is the crate named in algo.toml. The initiator is the terminal, the responder the
//! chip. The password is the input of the key derivation: the CAN, or SHA-1 of the MRZ information. The shared secret
//! is KSenc || KSmac; the context is sent and compared in the first message, which is empty in the ICAO protocol. The
//! 1024-bit group is the smallest of the standard and is weak today.

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
use aes::Aes128;
use cmac::{Cmac, KeyInit, Mac};
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use sha1::{Digest, Sha1};

/// Length of the shared secret.
const SS: usize = 32;
const PW: Len = Len::range(1, 1024);
const CONTEXT: usize = 1024;

/// The object identifier of this variant.
const OID: [u8; 10] = [4, 0, 127, 0, 7, 2, 2, 4, 3, 2];

fn kdf(k: &[u8], c: u8) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        Sha1::new()
            .chain_update(k)
            .chain_update([0, 0, 0, c])
            .finalize()[..16]
            .to_vec(),
    )
}

/// One block of AES-128, in the direction `encrypt`.
fn block(k: &[u8], b: &[u8], encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    let aes = Aes128::new_from_slice(k).map_err(|_| Error::Backend("aes"))?;
    let mut b = std::array::from_fn::<u8, 16, _>(|i| b[i]).into();
    if encrypt {
        aes.encrypt_block(&mut b);
    } else {
        aes.decrypt_block(&mut b);
    }
    Ok(Zeroizing::new(b.to_vec()))
}

/// A DER length.
fn length(n: usize) -> Vec<u8> {
    match n {
        0..=127 => vec![n as u8],
        128..=255 => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    }
}

/// The authentication token over the public key data object of the received key.
fn token(k: &[u8], public: &[u8]) -> Result<Vec<u8>> {
    let inner = [&[6, 10], &OID[..], &[TAG], &length(public.len()), public].concat();
    let mut m = <Cmac<Aes128> as KeyInit>::new_from_slice(k).map_err(|_| Error::Backend("cmac"))?;
    m.update(&[&[0x7f, 0x49], &length(inner.len())[..], &inner].concat());
    Ok(m.finalize().into_bytes()[..8].to_vec())
}

/// Encryption and MAC key of the session.
fn session(group: &Group, shared: &Element) -> Result<Zeroizing<Vec<u8>>> {
    let k = group.secret(shared)?;
    Ok(Zeroizing::new([&kdf(&k, 1)[..], &kdf(&k, 2)].concat()))
}

/// The pseudo-random number mapping R of the two nonces: enough blocks for `bits` + 64 bits.
fn expand(s: &[u8], t: &[u8], bits: usize) -> Result<Zeroizing<Vec<u8>>> {
    const C0: &[u8] = b"\xa6\x68\x89\x2a\x7c\x41\xe3\xca\x73\x9f\x40\xb0\x57\xd8\x59\x04";
    const C1: &[u8] = b"\xa4\xe1\x36\xac\x72\x5f\x73\x8b\x01\xc1\xf6\x02\x17\xc1\x88\xad";
    let mut k = block(t, s, true)?;
    let mut out = Zeroizing::new(Vec::new());
    while out.len() * 8 < bits + 64 {
        out.extend_from_slice(&block(&k[..], C1, true)?[..]);
        k = block(&k[..], C0, true)?;
    }
    Ok(out)
}

/// The empty mapping data of the chip.
const EMPTY: &[u8] = &[0x82, 0];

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

type Element = Num;
/// Tag of a public value.
const TAG: u8 = 0x84;
/// RFC 5114, section 2.1: 1024-bit modulus and generator of the subgroup of 160-bit order.
const P: &[u8] = &[
    0xb1, 0x0b, 0x8f, 0x96, 0xa0, 0x80, 0xe0, 0x1d, 0xde, 0x92, 0xde, 0x5e, 0xae, 0x5d, 0x54, 0xec,
    0x52, 0xc9, 0x9f, 0xbc, 0xfb, 0x06, 0xa3, 0xc6, 0x9a, 0x6a, 0x9d, 0xca, 0x52, 0xd2, 0x3b, 0x61,
    0x60, 0x73, 0xe2, 0x86, 0x75, 0xa2, 0x3d, 0x18, 0x98, 0x38, 0xef, 0x1e, 0x2e, 0xe6, 0x52, 0xc0,
    0x13, 0xec, 0xb4, 0xae, 0xa9, 0x06, 0x11, 0x23, 0x24, 0x97, 0x5c, 0x3c, 0xd4, 0x9b, 0x83, 0xbf,
    0xac, 0xcb, 0xdd, 0x7d, 0x90, 0xc4, 0xbd, 0x70, 0x98, 0x48, 0x8e, 0x9c, 0x21, 0x9a, 0x73, 0x72,
    0x4e, 0xff, 0xd6, 0xfa, 0xe5, 0x64, 0x47, 0x38, 0xfa, 0xa3, 0x1a, 0x4f, 0xf5, 0x5b, 0xcc, 0xc0,
    0xa1, 0x51, 0xaf, 0x5f, 0x0d, 0xc8, 0xb4, 0xbd, 0x45, 0xbf, 0x37, 0xdf, 0x36, 0x5c, 0x1a, 0x65,
    0xe6, 0x8c, 0xfd, 0xa7, 0x6d, 0x4d, 0xa7, 0x08, 0xdf, 0x1f, 0xb2, 0xbc, 0x2e, 0x4a, 0x43, 0x71,
];
const Q: &[u8] = &[
    0xf5, 0x18, 0xaa, 0x87, 0x81, 0xa8, 0xdf, 0x27, 0x8a, 0xba, 0x4e, 0x7d, 0x64, 0xb7, 0xcb, 0x9d,
    0x49, 0x46, 0x23, 0x53,
];
/// (P - 1) / Q.
const COFACTOR: &[u8] = &[
    0xb8, 0xeb, 0xe0, 0xf5, 0x91, 0x49, 0xe1, 0x8d, 0xba, 0x11, 0xa1, 0xea, 0x8c, 0xe5, 0x0d, 0xf2,
    0xc2, 0x54, 0x3f, 0xd2, 0xd2, 0xf3, 0xd3, 0x4e, 0x8e, 0x71, 0x97, 0xc6, 0xff, 0x46, 0x68, 0x66,
    0xf1, 0x50, 0xc5, 0x5e, 0x3e, 0x5b, 0x05, 0x34, 0xe6, 0x18, 0xf0, 0xa9, 0x4d, 0x0a, 0x4c, 0xca,
    0x5d, 0xdd, 0x87, 0x76, 0x5d, 0x2e, 0x34, 0x50, 0x2f, 0x00, 0x4c, 0x63, 0xc8, 0x9d, 0xf1, 0xbb,
    0x59, 0xca, 0x2a, 0x0a, 0xf5, 0x12, 0x8c, 0x86, 0xb5, 0x03, 0xca, 0x48, 0xf4, 0xed, 0xf0, 0x8b,
    0x47, 0x68, 0xff, 0x2e, 0xad, 0xfb, 0xf4, 0x25, 0x6a, 0xbc, 0x08, 0xa2, 0xf1, 0xa6, 0x7e, 0xb7,
    0x63, 0xe9, 0xb1, 0x0a, 0xe2, 0x46, 0xae, 0xcd, 0xae, 0xda, 0x30, 0xd0,
];

/// Length of an encoded element.
const POINT: usize = P.len();

/// The subgroup of order Q of the integers modulo P.
#[derive(Clone)]
struct Group {
    p: Ring,
    q: Ring,
}

impl Group {
    fn new() -> Result<Group> {
        Ok(Group {
            p: Ring::new(P)?,
            q: Ring::new(Q)?,
        })
    }

    fn mul(&self, b: &Element, k: &[u8]) -> Element {
        self.p.pow(b, k)
    }

    fn enc(&self, e: &Element) -> Vec<u8> {
        self.p.bytes(e).to_vec()
    }

    /// An element of the subgroup, not 1.
    fn dec(&self, b: &[u8]) -> Result<Element> {
        Len::fixed(POINT).check("message", b.len())?;
        let (e, one) = (self.p.num(b), Num::one(&self.p.params));
        if b >= P || e == one || self.p.pow(&e, Q) != one {
            return Err(Error::ProtocolAborted("invalid public value"));
        }
        Ok(e)
    }

    fn secret(&self, e: &Element) -> Result<Zeroizing<Vec<u8>>> {
        if *e == Num::one(&self.p.params) {
            return Err(Error::ProtocolAborted("the shared secret is trivial"));
        }
        Ok(self.p.bytes(e))
    }

    /// A private number, not 0.
    fn number(&self, rng: &mut dyn EntropySource) -> Result<Zeroizing<Vec<u8>>> {
        let mut b = Zeroizing::new([0u8; Q.len() + 16]);
        rng.fill(&mut b[..])?;
        let k = self.q.num(&b[..]);
        if k == Num::zero(&self.q.params) {
            return Err(Error::EntropyFailure("no usable number"));
        }
        Ok(self.q.bytes(&k))
    }

    /// The integrated mapping: the expanded nonces to the power of the cofactor.
    fn integrated(&self, s: &[u8], t: &[u8]) -> Result<Element> {
        let r = self.p.num(&expand(s, t, 8 * POINT)?);
        let g = self.p.pow(&r, COFACTOR);
        if g == Num::one(&self.p.params) || g == Num::zero(&self.p.params) {
            return Err(Error::ProtocolAborted("unusable nonces"));
        }
        Ok(g)
    }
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
        let group = Group::new()?;
        let k = kdf(password, 3);
        let name = context.to_vec();
        let mut t = Zeroizing::new([0u8; 16]);
        let own = group.number(rng)?;
        if matches!(role, PakeRole::Initiator) {
            rng.fill(&mut t[..])?;
            let hello = [&OID[..], context].concat();
            return Ok((
                wait(move |z| {
                    Len::fixed(16).check("message", z.len())?;
                    let s = block(&k, z, false)?;
                    let mapping = t.to_vec();
                    send(mapping, move |m| {
                        check(m == EMPTY)?;
                        let g = group.integrated(&s, &t[..])?;
                        let public = group.enc(&group.mul(&g, &own));
                        send(public.clone(), move |m| {
                            check(m != public)?;
                            let keys = session(&group, &group.mul(&group.dec(m)?, &own))?;
                            let expected = token(&keys[16..], &public)?;
                            send(token(&keys[16..], m)?, move |m| {
                                check(nextssl_core::ct_eq(m, &expected))?;
                                done(&keys, None)
                            })
                        })
                    })
                }),
                hello,
            ));
        }
        let mut s = Zeroizing::new([0u8; 16]);
        rng.fill(&mut s[..])?;
        let first = wait(move |m| {
            check(m == [&OID[..], &name].concat())?;
            send(block(&k, &s[..], true)?.to_vec(), move |m| {
                Len::fixed(16).check("message", m.len())?;
                let g = group.integrated(&s[..], m)?;
                send(EMPTY.to_vec(), move |m| {
                    let public = group.enc(&group.mul(&g, &own));
                    check(m != public)?;
                    let keys = session(&group, &group.mul(&group.dec(m)?, &own))?;
                    let expected = token(&keys[16..], &public)?;
                    let mine = token(&keys[16..], m)?;
                    send(public, move |m| {
                        check(nextssl_core::ct_eq(m, &expected))?;
                        done(&keys, Some(mine))
                    })
                })
            })
        });
        Ok((first, Vec::new()))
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
