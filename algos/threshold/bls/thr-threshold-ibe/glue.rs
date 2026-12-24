//! Threshold identity-based encryption: the key generation centre of Boneh-Franklin shared among n parties. The scheme
//! steps follow the papers; the big-number or group arithmetic is the crate named in algo.toml. The secret is a number
//! below the group order: 32 bytes little-endian. It is the master key. Operation Sign: input `u32be(share_len) ||
//! share || identity`, one round between at least t parties; the output is the private key of the identity for
//! `decrypt`.

use ark_bls12_381::{g1, g2, Bls12_381, Fr};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::{Pairing, PairingOutput},
    short_weierstrass::Projective,
    PrimeGroup,
};
use ark_ff::{field_hashers::DefaultFieldHasher, AdditiveGroup, Field, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{
    EntropySource, Error, Len, Params, Result, Share, Sizes, Threshold, ThresholdOp,
    ThresholdSession, ThresholdState, ThresholdStep, Zeroizing,
};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;

type P1 = Projective<g1::Config>;
type P2 = Projective<g2::Config>;
type Gt = PairingOutput<Bls12_381>;

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-thr-threshold-ibe-v1";
const MAX_N: usize = 32;
const SHARE: Len = Len::range(3, 1 << 16);

/// What all parties work on: the hashed identity.
type Ctx = (P2,);

fn prepare(data: &[u8]) -> Result<Ctx> {
    Ok((hash2(&[b"id", data])?,))
}

fn check(y: &P1, part: &P2, ctx: &Ctx) -> bool {
    e(&P1::generator(), part) == e(y, &ctx.0)
}

/// The private key of the identity.
fn finish(c: &[P1], sum: P2, ctx: &Ctx) -> Result<Vec<u8>> {
    if !check(&c[0], &sum, ctx) {
        return Err(Error::ProtocolAborted("the combined key is wrong"));
    }
    Ok(enc(&sum).to_vec())
}

/// Encrypts to an identity under the master public key (48 bytes).
pub fn encrypt(key: &[u8], id: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let (y, r) = (all::<P1>(key)?, draw(rng)?);
    let u = enc(&(P1::generator() * r));
    let k = enc(&(e(&y, &hash2(&[b"id", id])?) * r));
    Ok([&u[..], &seal(&[&k[..], &u].concat(), id, msg)].concat())
}

/// Decrypts with the private key of the identity.
pub fn decrypt(user_key: &[u8], id: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let d: P2 = all(user_key)?;
    let (u, c) = ct.split_at_checked(48).ok_or(Error::AuthenticationFailed)?;
    let k = enc(&e(&all(u).map_err(|_| Error::AuthenticationFailed)?, &d));
    open(&[&k[..], u].concat(), id, c)
}

/// The committed polynomial at `x`.
fn evaluate_points(a: &[P1], x: u16) -> P1 {
    a.iter().rev().fold(P1::zero(), |v, a| v * Fr::from(x) + a)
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

/// Every part with its length in front.
fn join(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(&(p.len() as u32).to_be_bytes());
        v.extend_from_slice(p);
    }
    v
}

fn digest(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha512::new();
    h.update(join(&[LABEL]));
    h.update(join(parts));
    Zeroizing::new(h.finalize().into())
}

fn draw(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    Ok(Fr::from_le_bytes_mod_order(&b[..]))
}

/// RFC 9380 hash to G2 (BLS12381G2_XMD:SHA-256_SSWU_RO_) with `LABEL` as the tag.
fn hash2(parts: &[&[u8]]) -> Result<P2> {
    let bad = |_| Error::Backend("hash to curve");
    MapToCurveBasedHasher::<P2, DefaultFieldHasher<Sha256, 128>, WBMap<g2::Config>>::new(LABEL)
        .and_then(|h| h.hash(&join(parts)))
        .map(Into::into)
        .map_err(bad)
}

/// XORs `data` with a SHA-512 key stream.
fn stream(k: &[u8], data: &mut [u8]) {
    for (i, c) in (0u32..).zip(data.chunks_mut(64)) {
        let s = digest(&[b"stream", k, &i.to_be_bytes()]);
        c.iter_mut().zip(s.iter()).for_each(|(c, s)| *c ^= s);
    }
}

fn tag(k: &[u8], label: &[u8], c: &[u8]) -> [u8; 32] {
    let t = digest(&[b"tag", k, &digest(&[b"data", label, c])[..]]);
    std::array::from_fn(|i| t[i])
}

/// Encrypts the message under the encapsulated group element and binds `label`.
fn seal(secret: &[u8], label: &[u8], msg: &[u8]) -> Vec<u8> {
    let (k, mut c) = (digest(&[b"key", secret]), msg.to_vec());
    stream(&k[..], &mut c);
    let t = tag(&k[..], label, &c);
    c.extend_from_slice(&t);
    c
}

fn open(secret: &[u8], label: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let k = digest(&[b"key", secret]);
    let n = ct
        .len()
        .checked_sub(32)
        .ok_or(Error::AuthenticationFailed)?;
    let (c, t) = ct.split_at(n);
    if !nextssl_core::ct_eq(&tag(&k[..], label, c), t) {
        return Err(Error::AuthenticationFailed);
    }
    let mut m = Zeroizing::new(c.to_vec());
    stream(&k[..], &mut m);
    Ok(m)
}
/// Lagrange coefficients at 0 for the points `ids` (different and not zero).
fn interpolate(ids: &[u16]) -> Vec<Fr> {
    let f = |i: &u16| Fr::from(*i);
    ids.iter()
        .map(|i| {
            let others = || ids.iter().filter(|j| *j != i);
            let num: Fr = others().map(f).product();
            let den: Fr = others().map(|j| f(j) - f(i)).product();
            num * den.inverse().unwrap_or(Fr::ZERO)
        })
        .collect()
}

/// Coefficients of a random polynomial with the given constant term.
fn polynomial(secret: Fr, t: usize, rng: &mut dyn EntropySource) -> Result<Zeroizing<Vec<Fr>>> {
    let mut a = Zeroizing::new(vec![secret]);
    for _ in 1..t {
        a.push(draw(rng)?);
    }
    Ok(a)
}

/// The polynomial at `x`.
fn evaluate(a: &[Fr], x: u16) -> Fr {
    a.iter().rev().fold(Fr::ZERO, |v, a| v * Fr::from(x) + a)
}

/// A share: `t || n || index || body`.
fn pack(t: usize, n: usize, i: u16, body: &[u8]) -> Result<Share> {
    Share::from_bytes(&[&[t as u8, n as u8, i as u8], body].concat(), SHARE)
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

fn sign(session: &ThresholdSession) -> Result<Started> {
    let (t, n, party) = (session.t, session.n, session.party);
    let (share, data) = sign_input(&session.input)?;
    if share.len() < 3 || share[..3] != [t as u8, n as u8, party as u8] {
        return Err(Error::InvalidInput("the share does not fit the session"));
    }
    let (x, c): (Fr, Vec<P1>) = all(&share[3..])?;
    let own_key = P1::generator() * x;
    if c.len() != usize::from(t) || own_key != evaluate_points(&c, party) {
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
        let ids: Vec<u16> = r.keys().copied().collect();
        let mut sum = Zero::zero();
        for ((id, piece), l) in r.iter().zip(interpolate(&ids)) {
            let piece = all(piece)?;
            let y = evaluate_points(&c, *id);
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
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(32)),
            ..Sizes::NONE
        }
    }

    fn max_parties(&self) -> usize {
        MAX_N
    }

    fn split(
        &self,
        secret: &[u8],
        t: usize,
        n: usize,
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<Share>> {
        nextssl_core::check_threshold(t, n, MAX_N)?;
        let s: Fr = all(secret)?;
        if s == Fr::ZERO {
            return Err(Error::InvalidInput("the secret is zero"));
        }
        let a = polynomial(s, t, rng)?;
        let c: Vec<P1> = a.iter().map(|a| P1::generator() * a).collect();
        (1..=n as u16)
            .map(|i| pack(t, n, i, &enc(&(evaluate(&a, i), c.clone()))))
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        let mut found = BTreeMap::new();
        let mut head = None;
        for s in shares {
            let [t, n, i, body @ ..] = s.as_bytes() else {
                return Err(Error::InvalidInput("malformed share"));
            };
            nextssl_core::check_threshold((*t).into(), (*n).into(), MAX_N)?;
            nextssl_core::check_party((*i).into(), (*n).into())?;
            let (x, c): (Fr, Vec<P1>) = all(body)?;
            let id = u16::from(*i);
            if c.len() != usize::from(*t) || P1::generator() * x != evaluate_points(&c, id) {
                return Err(Error::InvalidInput(
                    "the share does not fit its commitments",
                ));
            }
            if *head.get_or_insert_with(|| c.clone()) != c || found.insert(id, x).is_some() {
                return Err(Error::InvalidInput("the shares do not belong together"));
            }
        }
        let need = head.map_or(1, |c| c.len());
        if found.len() < need {
            return Err(Error::InvalidInput("too few shares"));
        }
        let ids: Vec<u16> = found.keys().copied().take(need).collect();
        let secret: Fr = interpolate(&ids)
            .iter()
            .zip(found.values())
            .map(|(l, x)| *l * x)
            .sum();
        Ok(enc(&secret))
    }

    fn start(&self, session: &ThresholdSession, _rng: &mut dyn EntropySource) -> Result<Started> {
        nextssl_core::check_threshold(session.t.into(), session.n.into(), MAX_N)?;
        nextssl_core::check_party(session.party.into(), session.n.into())?;
        match session.op {
            ThresholdOp::Dkg => Err(Error::Unsupported),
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
    fn any_parties() {
        let keep = |_: usize, _: &mut Vec<u8>| {};
        let x = Fr::from(123_456_789u64);
        let key = P1::generator() * x;
        let shares = Alg.split(&enc(&x), 3, 5, &mut Stream(9)).unwrap();
        let data = *b"alice";
        let ct = encrypt(&enc(&key), b"alice", b"secret text", &mut Stream(4)).unwrap();
        let put = |p: u16| input(shares[usize::from(p) - 1].as_bytes(), &data);
        for who in [&[1u16, 2, 3][..], &[2, 4, 5], &[1, 2, 3, 4, 5]] {
            for out in run(ThresholdOp::Sign, who, 3, 5, put, keep).unwrap() {
                assert_eq!(decrypt(&out, b"alice", &ct).unwrap()[..], *b"secret text");
                assert!(decrypt(&out, b"bob", &ct).is_err());
            }
            let spoil = |_: usize, list: &mut Vec<u8>| list[20] ^= 1;
            assert!(run(ThresholdOp::Sign, who, 3, 5, put, spoil).is_err());
        }
        assert!(run(ThresholdOp::Sign, &[1, 2], 3, 5, put, keep).is_err());
    }
}
