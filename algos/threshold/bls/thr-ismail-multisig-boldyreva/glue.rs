//! BLS multi-signature of Boldyreva (PKC 2003): one signature of all parties over one message. The scheme steps follow
//! supranational/blst commit b14d398b4fb1, bindings/rust/src/lib.rs (aggregate); the big-number or group arithmetic is
//! the crate named in algo.toml. All n parties sign (t = n). Operation Dkg: everybody makes a key pair and publishes
//! the key with a proof of possession. Operation Sign: input `u32be(share_len) || share || message`, one round; the
//! output is a BLS signature under the sum of the keys (`group_key`).

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{field_hashers::DefaultFieldHasher, Field, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{
    EntropySource, Error, Len, Params, Result, Threshold, ThresholdOp, ThresholdSession,
    ThresholdState, ThresholdStep, Zeroizing,
};
use sha2::Sha256;
use std::collections::BTreeMap;

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

const MAX_N: usize = 32;
/// The ciphersuite of the CFRG draft, public keys in G1.
const TAG: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

fn to_curve(msg: &[u8]) -> Result<P2> {
    let bad = |_| Error::Backend("hash to curve");
    MapToCurveBasedHasher::<P2, DefaultFieldHasher<Sha256, 128>, WBMap<g2::Config>>::new(TAG)
        .and_then(|h| h.hash(msg))
        .map(Into::into)
        .map_err(bad)
}

/// What all parties work on: the hashed message.
type Ctx = (P2,);

fn prepare(data: &[u8]) -> Result<Ctx> {
    Ok((to_curve(data)?,))
}

fn check(y: &P1, part: &P2, ctx: &Ctx) -> bool {
    e(&P1::generator(), part) == e(y, &ctx.0)
}

/// Verifies a plain BLS signature under a public key.
pub fn verify(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let y: P1 = all(key)?;
    let Ok(sig) = all::<P2>(sig) else {
        return Ok(false);
    };
    Ok(!y.is_zero() && e(&P1::generator(), &sig) == e(&y, &to_curve(msg)?))
}

fn finish(c: &[P1], sum: P2, ctx: &Ctx) -> Result<Vec<u8>> {
    if !check(&c.iter().sum(), &sum, ctx) {
        return Err(Error::ProtocolAborted("the combined signature is wrong"));
    }
    Ok(enc(&sum).to_vec())
}

/// The proof of possession that stops rogue keys: a signature of the key itself.
fn possession(key: &P1) -> Result<P2> {
    to_curve(&[b"possession".as_slice(), &enc(key)].concat())
}

/// The sum of all public keys, from a share made by operation Dkg.
pub fn group_key(share: &[u8]) -> Result<Vec<u8>> {
    let (_, c): (Fr, Vec<P1>) = all(share.get(3..).unwrap_or_default())?;
    Ok(enc(&c.iter().sum::<P1>()).to_vec())
}

/// The pairing.
fn e(a: &P1, b: &P2) -> Gt {
    Bls12_381::pairing(*a, *b)
}

/// The byte format of keys and ciphertexts: fixed-size values one after the other, lists with a 64-bit length.
trait Wire: Sized {
    fn write(&self, out: &mut Vec<u8>);
    fn read(b: &mut &[u8]) -> Result<Self>;
}

/// Compressed points (checked to be in the prime-order subgroup), target group elements and scalars.
macro_rules! wire {
    ($($t:ty)*) => {$(
        impl Wire for $t {
            fn write(&self, out: &mut Vec<u8>) {
                // writing to a vector cannot fail
                let _ = self.serialize_compressed(out);
            }
            fn read(b: &mut &[u8]) -> Result<Self> {
                Self::deserialize_compressed(b).map_err(|_| Error::InvalidInput("malformed group element or number"))
            }
        }
    )*};
}
wire!(P1 P2 Gt Fr u8);

impl<T: Wire> Wire for Vec<T> {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        self.iter().for_each(|x| x.write(out));
    }
    fn read(b: &mut &[u8]) -> Result<Self> {
        let bad = Error::InvalidInput("malformed list");
        let Some((n, rest)) = b.split_first_chunk::<8>() else {
            return Err(bad);
        };
        *b = rest;
        // every item takes at least one byte
        match usize::try_from(u64::from_le_bytes(*n)) {
            Ok(n) if n <= b.len() => (0..n).map(|_| T::read(b)).collect(),
            _ => Err(bad),
        }
    }
}

impl<const N: usize> Wire for [u8; N] {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
    fn read(b: &mut &[u8]) -> Result<Self> {
        let (v, rest) = b
            .split_first_chunk::<N>()
            .ok_or(Error::InvalidInput("too short"))?;
        *b = rest;
        Ok(*v)
    }
}

macro_rules! wire_tuple {
    ($($t:ident $i:tt)*) => {
        impl<$($t: Wire),*> Wire for ($($t,)*) {
            fn write(&self, out: &mut Vec<u8>) {
                $(self.$i.write(out);)*
            }
            fn read(b: &mut &[u8]) -> Result<Self> {
                Ok(($($t::read(b)?,)*))
            }
        }
    };
}
wire_tuple!(A 0 B 1);
wire_tuple!(A 0 B 1 C 2);
wire_tuple!(A 0 B 1 C 2 D 3);
wire_tuple!(A 0 B 1 C 2 D 3 E 4);

fn enc<T: Wire>(x: &T) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::new());
    x.write(&mut v);
    v
}

/// Reads one value from the front of `b`.
fn dec<T: Wire>(b: &mut &[u8]) -> Result<T> {
    T::read(b)
}

/// Reads a value that must fill `b`.
fn all<T: Wire>(mut b: &[u8]) -> Result<T> {
    let v = dec(&mut b)?;
    if !b.is_empty() {
        return Err(Error::InvalidInput("trailing bytes"));
    }
    Ok(v)
}

fn draw(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Fr::from_le_bytes_mod_order(&b[..]))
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
    let x = draw(rng)?;
    let y = P1::generator() * x;
    let mine = enc(&(y, possession(&y)? * x));
    let sent = message(party, &mine);
    let state = Round(move |msg: &[u8]| {
        let r = records(msg, n, 144)?;
        own(&r, party, &mine)?;
        if r.len() != usize::from(n) {
            return Err(Error::InvalidInput("a public key is missing"));
        }
        let mut keys = Vec::new();
        for r in r.values() {
            let (y, p): (P1, P2) = all(r)?;
            if y.is_zero() || e(&P1::generator(), &p) != e(&y, &possession(&y)?) {
                return Err(Error::ProtocolAborted("a proof of possession is wrong"));
            }
            keys.push(y);
        }
        let out = [&[n as u8, n as u8, party as u8], &enc(&(x, keys))[..]].concat();
        Ok(ThresholdStep::Done(Zeroizing::new(out), None))
    });
    Ok((Box::new(state), sent))
}

fn sign(session: &ThresholdSession) -> Result<Started> {
    let (t, n, party) = (session.t, session.n, session.party);
    let (share, data) = sign_input(&session.input)?;
    if share.len() < 3 || share[..3] != [t as u8, n as u8, party as u8] {
        return Err(Error::InvalidInput("the share does not fit the session"));
    }
    let (x, c): (Fr, Vec<P1>) = all(&share[3..])?;
    let own_key = P1::generator() * x;
    if c.len() != usize::from(n) || own_key != c[usize::from(party) - 1] {
        return Err(Error::InvalidInput(
            "the share does not fit its commitments",
        ));
    }
    let ctx = prepare(data)?;
    let mine = enc(&(ctx.0 * x));
    let sent = message(party, &mine);
    let state = Round(move |msg: &[u8]| {
        let r = records(msg, n, 96)?;
        own(&r, party, &mine)?;
        if r.len() < usize::from(t) {
            return Err(Error::InvalidInput("fewer parties than the threshold"));
        }
        let mut sum = Zero::zero();
        for ((id, piece), l) in r.iter().zip(std::iter::repeat(Fr::ONE)) {
            let piece = all(piece)?;
            let y = c[usize::from(*id) - 1];
            if !check(&y, &piece, &ctx) {
                return Err(Error::ProtocolAborted("a partial result is wrong"));
            }
            sum += piece * l;
        }
        Ok(ThresholdStep::Done(
            Zeroizing::new(finish(&c, sum, &ctx)?),
            None,
        ))
    });
    Ok((Box::new(state), sent))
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
            ThresholdOp::Sign => sign(session),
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
    fn all_sign() {
        let keep = |_: usize, _: &mut Vec<u8>| {};
        let spoil = |_: usize, list: &mut Vec<u8>| list[20] ^= 1;
        for n in 2..4u16 {
            let who: Vec<u16> = (1..=n).collect();
            let shares = run(ThresholdOp::Dkg, &who, n, n, |_| Vec::new(), keep).unwrap();
            assert!(run(ThresholdOp::Dkg, &who, n, n, |_| Vec::new(), spoil).is_err());
            let put = |p: u16| input(&shares[usize::from(p) - 1], b"text");
            let sigs = run(ThresholdOp::Sign, &who, n, n, put, keep).unwrap();
            assert!(sigs.iter().all(|s| *s == sigs[0]));
            let key = group_key(&shares[0]).unwrap();
            assert!(verify(&key, b"text", &sigs[0]).unwrap());
            assert!(!verify(&key, b"texT", &sigs[0]).unwrap());
            assert!(run(ThresholdOp::Sign, &who, n, n, put, spoil).is_err());
        }
    }

    /// Computed by the separate Python implementation.
    #[test]
    fn reference() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let (key, sig) = (hex("b738813bcb286d4096daf6db2f3dd5e074889fd2f9afd861b539d533cb25219cd6821c2deb324c499ae4e49bbef790f2"), hex("918c57c40b904f8c1788bc74cef70b8b60edc4329f078224071ec60a5c54c83d1f2f5738fbbfd9d3ea23bab09f8fbe7116f5c09cb734e697c1147e90e5da1f1dc09314a5eab3e06971e9155e88a3c3f88fe6140040db8bf7afdc3dba5b760dcc"));
        assert!(verify(&key, b"reference message", &sig).unwrap());
        assert!(!verify(&key, b"reference massage", &sig).unwrap());
    }
}
