//! J-PAKE over a 3072-bit field with SHA-256 and key confirmation. The scheme steps follow Bouncy Castle,
//! crypto/agreement/jpake; the big-number or group arithmetic is the crate named in algo.toml. Hash input and
//! confirmation tags as in Bouncy Castle, except that the challenge hash is read as a positive number, as the RFC has
//! it. The names in the proofs are "initiator " and "responder " with the context. Shared secret: SHA-256(K ||
//! "JPAKE_KEY").

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use hmac::{Hmac, KeyInit, Mac};
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use sha2::{Digest, Sha256};

/// Length of the shared secret.
const SS: usize = 32;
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

/// The group: 3072-bit modulus, subgroup of 256-bit order (NIST example, as in Bouncy Castle).
const P: &[u8] = &[
    0x90, 0x06, 0x64, 0x55, 0xb5, 0xcf, 0xc3, 0x8f, 0x9c, 0xaa, 0x4a, 0x48, 0xb4, 0x28, 0x1f, 0x29,
    0x2c, 0x26, 0x0f, 0xee, 0xf0, 0x1f, 0xd6, 0x10, 0x37, 0xe5, 0x62, 0x58, 0xa7, 0x79, 0x5a, 0x1c,
    0x7a, 0xd4, 0x60, 0x76, 0x98, 0x2c, 0xe6, 0xbb, 0x95, 0x69, 0x36, 0xc6, 0xab, 0x4d, 0xcf, 0xe0,
    0x5e, 0x67, 0x84, 0x58, 0x69, 0x40, 0xca, 0x54, 0x4b, 0x9b, 0x21, 0x40, 0xe1, 0xeb, 0x52, 0x3f,
    0x00, 0x9d, 0x20, 0xa7, 0xe7, 0x88, 0x0e, 0x4e, 0x5b, 0xfa, 0x69, 0x0f, 0x1b, 0x90, 0x04, 0xa2,
    0x78, 0x11, 0xcd, 0x99, 0x04, 0xaf, 0x70, 0x42, 0x0e, 0xef, 0xd6, 0xea, 0x11, 0xef, 0x7d, 0xa1,
    0x29, 0xf5, 0x88, 0x35, 0xff, 0x56, 0xb8, 0x9f, 0xaa, 0x63, 0x7b, 0xc9, 0xac, 0x2e, 0xfa, 0xab,
    0x90, 0x34, 0x02, 0x22, 0x9f, 0x49, 0x1d, 0x8d, 0x34, 0x85, 0x26, 0x1c, 0xd0, 0x68, 0x69, 0x9b,
    0x6b, 0xa5, 0x8a, 0x1d, 0xdb, 0xbe, 0xf6, 0xdb, 0x51, 0xe8, 0xfe, 0x34, 0xe8, 0xa7, 0x8e, 0x54,
    0x2d, 0x7b, 0xa3, 0x51, 0xc2, 0x1e, 0xa8, 0xd8, 0xf1, 0xd2, 0x9f, 0x5d, 0x5d, 0x15, 0x93, 0x94,
    0x87, 0xe2, 0x7f, 0x44, 0x16, 0xb0, 0xca, 0x63, 0x2c, 0x59, 0xef, 0xd1, 0xb1, 0xeb, 0x66, 0x51,
    0x1a, 0x5a, 0x0f, 0xbf, 0x61, 0x5b, 0x76, 0x6c, 0x58, 0x62, 0xd0, 0xbd, 0x8a, 0x3f, 0xe7, 0xa0,
    0xe0, 0xda, 0x0f, 0xb2, 0xfe, 0x1f, 0xcb, 0x19, 0xe8, 0xf9, 0x99, 0x6a, 0x8e, 0xa0, 0xfc, 0xcd,
    0xe5, 0x38, 0x17, 0x52, 0x38, 0xfc, 0x8b, 0x0e, 0xe6, 0xf2, 0x9a, 0xf7, 0xf6, 0x42, 0x77, 0x3e,
    0xbe, 0x8c, 0xd5, 0x40, 0x24, 0x15, 0xa0, 0x14, 0x51, 0xa8, 0x40, 0x47, 0x6b, 0x2f, 0xce, 0xb0,
    0xe3, 0x88, 0xd3, 0x0d, 0x4b, 0x37, 0x6c, 0x37, 0xfe, 0x40, 0x1c, 0x2a, 0x2c, 0x2f, 0x94, 0x1d,
    0xad, 0x17, 0x9c, 0x54, 0x0c, 0x1c, 0x8c, 0xe0, 0x30, 0xd4, 0x60, 0xc4, 0xd9, 0x83, 0xbe, 0x9a,
    0xb0, 0xb2, 0x0f, 0x69, 0x14, 0x4c, 0x1a, 0xe1, 0x3f, 0x93, 0x83, 0xea, 0x1c, 0x08, 0x50, 0x4f,
    0xb0, 0xbf, 0x32, 0x15, 0x03, 0xef, 0xe4, 0x34, 0x88, 0x31, 0x0d, 0xd8, 0xdc, 0x77, 0xec, 0x5b,
    0x83, 0x49, 0xb8, 0xbf, 0xe9, 0x7c, 0x2c, 0x56, 0x0e, 0xa8, 0x78, 0xde, 0x87, 0xc1, 0x1e, 0x3d,
    0x59, 0x7f, 0x1f, 0xea, 0x74, 0x2d, 0x73, 0xee, 0xc7, 0xf3, 0x7b, 0xe4, 0x39, 0x49, 0xef, 0x1a,
    0x0d, 0x15, 0xc3, 0xf3, 0xe3, 0xfc, 0x0a, 0x83, 0x35, 0x61, 0x70, 0x55, 0xac, 0x91, 0x32, 0x8e,
    0xc2, 0x2b, 0x50, 0xfc, 0x15, 0xb9, 0x41, 0xd3, 0xd1, 0x62, 0x4c, 0xd8, 0x8b, 0xc2, 0x5f, 0x3e,
    0x94, 0x1f, 0xdd, 0xc6, 0x20, 0x06, 0x89, 0x58, 0x1b, 0xfe, 0xc4, 0x16, 0xb4, 0xb2, 0xcb, 0x73,
];
const G: &[u8] = &[
    0x5e, 0x5c, 0xba, 0x99, 0x2e, 0x0a, 0x68, 0x0d, 0x88, 0x5e, 0xb9, 0x03, 0xae, 0xa7, 0x8e, 0x4a,
    0x45, 0xa4, 0x69, 0x10, 0x3d, 0x44, 0x8e, 0xde, 0x3b, 0x7a, 0xcc, 0xc5, 0x4d, 0x52, 0x1e, 0x37,
    0xf8, 0x4a, 0x4b, 0xdd, 0x5b, 0x06, 0xb0, 0x97, 0x0c, 0xc2, 0xd2, 0xbb, 0xb7, 0x15, 0xf7, 0xb8,
    0x28, 0x46, 0xf9, 0xa0, 0xc3, 0x93, 0x91, 0x4c, 0x79, 0x2e, 0x6a, 0x92, 0x3e, 0x21, 0x17, 0xab,
    0x80, 0x52, 0x76, 0xa9, 0x75, 0xaa, 0xdb, 0x52, 0x61, 0xd9, 0x16, 0x73, 0xea, 0x9a, 0xaf, 0xfe,
    0xec, 0xbf, 0xa6, 0x18, 0x3d, 0xfc, 0xb5, 0xd3, 0xb7, 0x33, 0x2a, 0xa1, 0x92, 0x75, 0xaf, 0xa1,
    0xf8, 0xec, 0x0b, 0x60, 0xfb, 0x6f, 0x66, 0xcc, 0x23, 0xae, 0x48, 0x70, 0x79, 0x1d, 0x59, 0x82,
    0xaa, 0xd1, 0xaa, 0x94, 0x85, 0xfd, 0x8f, 0x4a, 0x60, 0x12, 0x6f, 0xeb, 0x2c, 0xf0, 0x5d, 0xb8,
    0xa7, 0xf0, 0xf0, 0x9b, 0x33, 0x97, 0xf3, 0x93, 0x7f, 0x2e, 0x90, 0xb9, 0xe5, 0xb9, 0xc9, 0xb6,
    0xef, 0xef, 0x64, 0x2b, 0xc4, 0x83, 0x51, 0xc4, 0x6f, 0xb1, 0x71, 0xb9, 0xbf, 0xa9, 0xef, 0x17,
    0xa9, 0x61, 0xce, 0x96, 0xc7, 0xe7, 0xa7, 0xcc, 0x3d, 0x3d, 0x03, 0xdf, 0xad, 0x10, 0x78, 0xba,
    0x21, 0xda, 0x42, 0x51, 0x98, 0xf0, 0x7d, 0x24, 0x81, 0x62, 0x2b, 0xce, 0x45, 0x96, 0x9d, 0x9c,
    0x4d, 0x60, 0x63, 0xd7, 0x2a, 0xb7, 0xa0, 0xf0, 0x8b, 0x2f, 0x49, 0xa7, 0xcc, 0x6a, 0xf3, 0x35,
    0xe0, 0x8c, 0x47, 0x20, 0xe3, 0x14, 0x76, 0xb6, 0x72, 0x99, 0xe2, 0x31, 0xf8, 0xbd, 0x90, 0xb3,
    0x9a, 0xc3, 0xae, 0x3b, 0xe0, 0xc6, 0xb6, 0xca, 0xce, 0xf8, 0x28, 0x9a, 0x2e, 0x28, 0x73, 0xd5,
    0x8e, 0x51, 0xe0, 0x29, 0xca, 0xfb, 0xd5, 0x5e, 0x68, 0x41, 0x48, 0x9a, 0xb6, 0x6b, 0x5b, 0x4b,
    0x9b, 0xa6, 0xe2, 0xf7, 0x84, 0x66, 0x08, 0x96, 0xaf, 0xf3, 0x87, 0xd9, 0x28, 0x44, 0xcc, 0xb8,
    0xb6, 0x94, 0x75, 0x49, 0x6d, 0xe1, 0x9d, 0xa2, 0xe5, 0x82, 0x59, 0xb0, 0x90, 0x48, 0x9a, 0xc8,
    0xe6, 0x23, 0x63, 0xcd, 0xf8, 0x2c, 0xfd, 0x8e, 0xf2, 0xa4, 0x27, 0xab, 0xcd, 0x65, 0x75, 0x0b,
    0x50, 0x6f, 0x56, 0xdd, 0xe3, 0xb9, 0x88, 0x56, 0x7a, 0x88, 0x12, 0x6b, 0x91, 0x4d, 0x78, 0x28,
    0xe2, 0xb6, 0x3a, 0x6d, 0x7e, 0xd0, 0x74, 0x7e, 0xc5, 0x9e, 0x0e, 0x0a, 0x23, 0xce, 0x7d, 0x8a,
    0x74, 0xc1, 0xd2, 0xc2, 0xa7, 0xaf, 0xb6, 0xa2, 0x97, 0x99, 0x62, 0x0f, 0x00, 0xe1, 0x1c, 0x33,
    0x78, 0x7f, 0x7d, 0xed, 0x3b, 0x30, 0xe1, 0xa2, 0x2d, 0x09, 0xf1, 0xfb, 0xda, 0x1a, 0xbb, 0xbf,
    0xbf, 0x25, 0xca, 0xe0, 0x5a, 0x13, 0xf8, 0x12, 0xe3, 0x45, 0x63, 0xf9, 0x94, 0x10, 0xe7, 0x3b,
];
const Q: &[u8] = &[
    0xcf, 0xa0, 0x47, 0x8a, 0x54, 0x71, 0x7b, 0x08, 0xce, 0x64, 0x80, 0x5b, 0x76, 0xe5, 0xb1, 0x42,
    0x49, 0xa7, 0x7a, 0x48, 0x38, 0x46, 0x9d, 0xf7, 0xf7, 0xdc, 0x98, 0x7e, 0xfc, 0xcf, 0xb1, 0x1d,
];

/// The modulus of the group and its order.
#[derive(Clone)]
struct Group {
    p: Ring,
    q: Ring,
}

fn hash(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    Zeroizing::new(h.finalize().to_vec())
}

/// Without leading zeros and with the length in front.
fn block(b: &[u8]) -> Vec<u8> {
    let b = &b[b.iter().take_while(|b| **b == 0).count()..];
    [&(b.len() as u32).to_be_bytes(), b].concat()
}

/// Length of a public key with its proof: key, commitment, response.
const KEY: usize = 384 + 384 + 32;

impl Group {
    fn number(&self, rng: &mut dyn EntropySource) -> Result<Zeroizing<Vec<u8>>> {
        let mut b = Zeroizing::new([0u8; 48]);
        rng.fill(&mut b[..])?;
        let k = self.q.num(&b[..]);
        if k == Num::zero(&self.q.params) {
            return Err(Error::EntropyFailure("no usable number"));
        }
        Ok(self.q.bytes(&k))
    }

    fn challenge(&self, g: &Num, v: &[u8], x: &[u8], name: &[u8]) -> Num {
        self.q.num(&hash(&[
            &block(&self.p.bytes(g)),
            &block(v),
            &block(x),
            &block(name),
        ]))
    }

    /// g^x with a proof of knowledge.
    fn write(&self, g: &Num, x: &[u8], v: &[u8], name: &[u8]) -> Vec<u8> {
        let (public, commitment) = (
            self.p.bytes(&self.p.pow(g, x)),
            self.p.bytes(&self.p.pow(g, v)),
        );
        let r = self.q.num(v) - self.q.num(x) * self.challenge(g, &commitment, &public, name);
        [&public[..], &commitment, &self.q.bytes(&r)].concat()
    }

    /// An element of the subgroup, not 1, with a valid proof.
    fn read(&self, g: &Num, m: &[u8], name: &[u8]) -> Result<Num> {
        Len::fixed(KEY).check("message", m.len())?;
        let (public, commitment, r) = (&m[..384], &m[384..768], &m[768..]);
        let (x, one) = (self.p.num(public), Num::one(&self.p.params));
        if public >= P
            || commitment >= P
            || r >= Q
            || *g == one
            || x == one
            || self.p.pow(&x, Q) != one
        {
            return Err(Error::ProtocolAborted("malformed key"));
        }
        let h = self.q.bytes(&self.challenge(g, commitment, public, name));
        if self.p.pow(g, r) * self.p.pow(&x, &h) != self.p.num(commitment) {
            return Err(Error::ProtocolAborted("the proof of knowledge is wrong"));
        }
        Ok(x)
    }

    fn read_two(&self, m: &[u8], name: &[u8]) -> Result<[Num; 2]> {
        let g = self.p.num(G);
        Ok([
            self.read(&g, &m[..KEY], name)?,
            self.read(&g, &m[KEY..], name)?,
        ])
    }

    /// x s modulo the order.
    fn times(&self, x: &[u8], s: &Num) -> Zeroizing<Vec<u8>> {
        self.q.bytes(&(self.q.num(x) * s))
    }

    /// K = (B / X2^(x2 s))^x2 with the second key pair of this side.
    fn key(&self, theirs: &Num, second: &Num, x2: &[u8], s: &Num) -> Zeroizing<Vec<u8>> {
        let e = self.q.bytes(&-(self.q.num(x2) * s));
        self.p
            .bytes(&self.p.pow(&(theirs * self.p.pow(second, &e)), x2))
    }
}

/// The confirmation of the side with the first name and its keys first.
fn tag(k: &[u8], names: [&[u8]; 2], keys: [&Zeroizing<Vec<u8>>; 4]) -> Result<Vec<u8>> {
    let strip = |b: &[u8]| b[b.iter().take_while(|b| **b == 0).count()..].to_vec();
    let mac = hash(&[&strip(k), b"JPAKE_KC"]);
    let mut m =
        <Hmac<Sha256> as KeyInit>::new_from_slice(&mac).map_err(|_| Error::Backend("hmac"))?;
    m.update(b"KC_1_U");
    names.iter().for_each(|n| m.update(n));
    keys.iter().for_each(|n| m.update(&strip(n)));
    Ok(m.finalize().into_bytes().to_vec())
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
        let group = Group {
            p: Ring::new(P)?,
            q: Ring::new(Q)?,
        };
        let s = group.q.num(password);
        if s == Num::zero(&group.q.params) {
            return Err(Error::InvalidInput(
                "the password is 0 modulo the group order",
            ));
        }
        let first = matches!(role, PakeRole::Initiator);
        let names = [&b"initiator "[..], b"responder "].map(|n| [n, context].concat());
        let [i, r] = names;
        let (mine, theirs) = if first { (i, r) } else { (r, i) };
        let mut n = Vec::new();
        for _ in 0..5 {
            n.push(group.number(rng)?);
        }
        let g = group.p.num(G);
        let own = [group.p.pow(&g, &n[0]), group.p.pow(&g, &n[2])];
        let round1 = [
            group.write(&g, &n[0], &n[1], &mine),
            group.write(&g, &n[2], &n[3], &mine),
        ]
        .concat();
        if first {
            return Ok((
                wait(move |m| {
                    Len::fixed(3 * KEY).check("message", m.len())?;
                    let p = group.read_two(&m[..2 * KEY], &theirs)?;
                    let b = group.read(&(&own[0] * &own[1] * &p[0]), &m[2 * KEY..], &theirs)?;
                    let k = group.key(&b, &p[1], &n[2], &s);
                    let round2 = group.write(
                        &(&p[0] * &p[1] * &own[0]),
                        &group.times(&n[2], &s),
                        &n[4],
                        &mine,
                    );
                    let e = [&own[0], &own[1], &p[0], &p[1]].map(|n| group.p.bytes(n));
                    let (confirm, expected) = (
                        tag(&k, [&mine, &theirs], [&e[0], &e[1], &e[2], &e[3]])?,
                        tag(&k, [&theirs, &mine], [&e[2], &e[3], &e[0], &e[1]])?,
                    );
                    send([round2, confirm].concat(), move |m| {
                        check(nextssl_core::ct_eq(m, &expected))?;
                        done(&hash(&[&k, b"JPAKE_KEY"]), None)
                    })
                }),
                round1,
            ));
        }
        let waiting = wait(move |m| {
            Len::fixed(2 * KEY).check("message", m.len())?;
            let p = group.read_two(m, &theirs)?;
            let round2 = group.write(
                &(&p[0] * &p[1] * &own[0]),
                &group.times(&n[2], &s),
                &n[4],
                &mine,
            );
            send([round1, round2].concat(), move |m| {
                Len::fixed(KEY + 32).check("message", m.len())?;
                let a = group.read(&(&own[0] * &own[1] * &p[0]), &m[..KEY], &theirs)?;
                let k = group.key(&a, &p[1], &n[2], &s);
                let e = [&own[0], &own[1], &p[0], &p[1]].map(|n| group.p.bytes(n));
                check(nextssl_core::ct_eq(
                    &m[KEY..],
                    &tag(&k, [&theirs, &mine], [&e[2], &e[3], &e[0], &e[1]])?,
                ))?;
                let confirm = tag(&k, [&mine, &theirs], [&e[0], &e[1], &e[2], &e[3]])?;
                done(&hash(&[&k, b"JPAKE_KEY"]), Some(confirm))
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
