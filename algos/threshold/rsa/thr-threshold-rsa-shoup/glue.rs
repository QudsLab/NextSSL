//! Threshold RSA signature of Shoup (EUROCRYPT 2000). The scheme steps follow niclabs/tcrsa commit f8ebd8f6f3aa; the
//! big-number or group arithmetic is the crate named in algo.toml. The secret is `p || q`, two safe primes of the same
//! length; e = 65537. Operation Sign: input `u32be(share_len) || share || message`, one round between at least t
//! parties; the output is the plain RSASSA-PKCS1-v1_5 signature with SHA-256.

use nextssl_core::{
    EntropySource, Error, Len, Params, Result, Share, Threshold, ThresholdOp, ThresholdSession,
    ThresholdState, ThresholdStep, Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-thr-threshold-rsa-shoup-v1";
const MAX_N: usize = 32;
const SHARE: Len = Len::range(3, 1 << 16);
const E: u32 = 65537;
/// Bits of the modulus.
const MIN: usize = 1024;
const MAX: usize = 8192;

/// A number with a sign.
type Signed = (bool, BigUint);

fn num(x: usize) -> BigUint {
    BigUint::from(x as u64)
}

/// n!, which makes all Lagrange coefficients integers.
fn factorial(n: usize) -> BigUint {
    (1..=n).map(num).product()
}

/// The Lagrange coefficient of `i` at 0, times n!.
fn lagrange(delta: &BigUint, ids: &[u16], i: u16) -> Signed {
    let (mut a, mut b, mut minus) = (delta.clone(), num(1), false);
    for j in ids.iter().filter(|j| **j != i) {
        a *= num(usize::from(*j));
        b *= num(usize::from(i.abs_diff(*j)));
        minus ^= *j < i;
    }
    (minus, a / b)
}

fn inverse(x: &BigUint, m: &BigUint) -> Result<BigUint> {
    x.mod_inverse(m)
        .and_then(|i| i.to_biguint())
        .ok_or(Error::InvalidInput("no inverse"))
}

fn signed_pow(x: &BigUint, e: &Signed, m: &BigUint) -> Result<BigUint> {
    let y = x.modpow(&e.1, m);
    if e.0 {
        inverse(&y, m)
    } else {
        Ok(y)
    }
}

/// Big-endian with exactly `n` bytes.
fn fixed(x: &BigUint, n: usize) -> Vec<u8> {
    let b = x.to_bytes_be();
    [vec![0; n.saturating_sub(b.len())], b].concat()
}

/// A random number below 2^(8 n).
fn random(n: usize, rng: &mut dyn EntropySource) -> Result<BigUint> {
    let mut b = Zeroizing::new(vec![0; n]);
    rng.fill(&mut b)?;
    Ok(BigUint::from_bytes_be(&b))
}

/// Reads `p || q`, two different safe primes of the same length; returns p q and (p - 1)(q - 1) / 4.
fn modulus(b: &[u8]) -> Result<(BigUint, BigUint)> {
    let bad =
        || Error::InvalidInput("the secret must be two different safe primes of the same length");
    if b.len() % 2 != 0 || !(MIN / 8..=MAX / 8).contains(&b.len()) {
        return Err(bad());
    }
    let (p, q) = b.split_at(b.len() / 2);
    let (p, q) = (BigUint::from_bytes_be(p), BigUint::from_bytes_be(q));
    let half = |p: &BigUint| p >> 1;
    let safe =
        |p: &BigUint| p % 4u8 == num(3) && probably_prime(&half(p), 20) && probably_prime(p, 20);
    if p == q || p.bits() != 4 * b.len() || q.bits() != p.bits() || !safe(&p) || !safe(&q) {
        return Err(bad());
    }
    Ok((&p * &q, half(&p) * half(&q)))
}

/// The hash for the proof that a partial result has the right exponent.
fn proof_hash(parts: &[&BigUint]) -> BigUint {
    let mut h = Sha256::new_with_prefix(LABEL);
    for p in parts {
        let b = p.to_bytes_be();
        h.update((b.len() as u32).to_be_bytes());
        h.update(b);
    }
    BigUint::from_bytes_be(&h.finalize())
}

/// The public part of a share: modulus, verification base and one verification key per party.
struct Public {
    m: BigUint,
    v: BigUint,
    keys: Vec<BigUint>,
}

/// Reads `len || modulus || v || v_1 .. v_n || share`.
fn open_share(b: &[u8], n: usize) -> Result<(Public, BigUint)> {
    let bad = Error::InvalidInput("malformed share");
    let Some((l, rest)) = b.split_first_chunk::<2>() else {
        return Err(bad);
    };
    let l = usize::from(u16::from_be_bytes(*l));
    if l < 16 || rest.len() <= l * (n + 2) {
        return Err(bad);
    }
    let (public, s) = rest.split_at(l * (n + 2));
    let mut x = public.chunks(l).map(BigUint::from_bytes_be);
    let (Some(m), Some(v)) = (x.next(), x.next()) else {
        return Err(bad);
    };
    Ok((
        Public {
            m,
            v,
            keys: x.collect(),
        },
        BigUint::from_bytes_be(s),
    ))
}

/// `x^(2 n! s)` modulo m with the proof that the exponent is the one of the verification key.
fn part(
    p: &Public,
    party: u16,
    x: &BigUint,
    s: &BigUint,
    delta: &BigUint,
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    let (l, m) = (p.m.bits().div_ceil(8), &p.m);
    let xi = x.modpow(&(delta * s * 2u8), m);
    let base = x.modpow(&(delta * 4u8), m);
    let r = random(l + 64, rng)?;
    let vi = &p.keys[usize::from(party) - 1];
    let square = xi.modpow(&num(2), m);
    let c = proof_hash(&[
        &p.v,
        &base,
        vi,
        &square,
        &p.v.modpow(&r, m),
        &base.modpow(&r, m),
    ]);
    let z = s * &c + r;
    Ok([fixed(&xi, l), fixed(&c, 32), fixed(&z, l + 65)].concat())
}

/// Checks a partial result and returns it.
fn read_part(p: &Public, party: u16, x: &BigUint, delta: &BigUint, b: &[u8]) -> Result<BigUint> {
    let (l, m) = (p.m.bits().div_ceil(8), &p.m);
    let (xi, c, z) = (&b[..l], &b[l..l + 32], &b[l + 32..]);
    let (xi, c, z) = (
        BigUint::from_bytes_be(xi),
        BigUint::from_bytes_be(c),
        BigUint::from_bytes_be(z),
    );
    let base = x.modpow(&(delta * 4u8), m);
    let vi = &p.keys[usize::from(party) - 1];
    let square = xi.modpow(&num(2), m);
    let bad = |_| Error::ProtocolAborted("a partial result is wrong");
    let a = p.v.modpow(&z, m) * inverse(&vi.modpow(&c, m), m).map_err(bad)? % m;
    let b = base.modpow(&z, m) * inverse(&square.modpow(&c, m), m).map_err(bad)? % m;
    if proof_hash(&[&p.v, &base, vi, &square, &a, &b]) != c {
        return Err(Error::ProtocolAborted("a partial result is wrong"));
    }
    Ok(xi)
}

/// Shares `d` with a random polynomial modulo `order`; the verification keys are powers of a random square.
fn deal(
    m: &BigUint,
    order: &BigUint,
    d: BigUint,
    t: usize,
    n: usize,
    rng: &mut dyn EntropySource,
) -> Result<Vec<Share>> {
    let l = m.bits().div_ceil(8);
    let mut a = vec![d];
    for _ in 1..t {
        a.push(random(l + 16, rng)? % order);
    }
    let r = random(l + 16, rng)? % m;
    let v = &r * &r % m;
    let shares: Vec<BigUint> = (1..=n)
        .map(|i| a.iter().rev().fold(num(0), |s, a| (s * num(i) + a) % order))
        .collect();
    let mut public = (l as u16).to_be_bytes().to_vec();
    public.extend(fixed(m, l));
    public.extend(fixed(&v, l));
    shares
        .iter()
        .for_each(|s| public.extend(fixed(&v.modpow(s, m), l)));
    (1u16..)
        .zip(&shares)
        .map(|(i, s)| pack(t, n, i, &[&public[..], &fixed(s, l)].concat()))
        .collect()
}

/// EMSA-PKCS1-v1_5 with SHA-256 (RFC 8017).
fn encode(msg: &[u8], l: usize) -> BigUint {
    const INFO: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0, 0x04, 0x20,
    ];
    let pad = vec![0xff; l.saturating_sub(54)];
    BigUint::from_bytes_be(&[&[0, 1], &pad[..], &[0], &INFO, &Sha256::digest(msg)].concat())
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

fn sign(session: &ThresholdSession, rng: &mut dyn EntropySource) -> Result<Started> {
    let (t, n, party) = (session.t, session.n, session.party);
    let (share, data) = sign_input(&session.input)?;
    if share.len() < 3 || share[..3] != [t as u8, n as u8, party as u8] {
        return Err(Error::InvalidInput("the share does not fit the session"));
    }
    let (p, s) = open_share(&share[3..], n.into())?;
    let l = p.m.bits().div_ceil(8);
    if !(MIN / 8..=MAX / 8).contains(&l) {
        return Err(Error::InvalidInput("the modulus has a bad size"));
    }
    let x = encode(data, l);
    let delta = factorial(n.into());
    let mine = part(&p, party, &x, &s, &delta, rng)?;
    let sent = message(party, &mine);
    let state = Round(move |msg: &[u8]| {
        let r = records(msg, n, mine.len())?;
        own(&r, party, &mine)?;
        if r.len() < usize::from(t) {
            return Err(Error::InvalidInput("fewer parties than the threshold"));
        }
        let ids: Vec<u16> = r.keys().copied().collect();
        let mut w = num(1);
        for (id, b) in &r {
            let xi = read_part(&p, *id, &x, &delta, b)?;
            let (minus, l) = lagrange(&delta, &ids, *id);
            w = w * signed_pow(&xi, &(minus, l * 2u8), &p.m)? % &p.m;
        }
        // w^e = x^(4 n!^2) and 4 n!^2 is prime to e, so w and x give the e-th root of x
        let k = &delta * &delta * 4u8;
        let e = BigUint::from(E);
        let a = inverse(&(&k % &e), &e)?;
        let b = (&a * &k - 1u8) / &e;
        let y = w.modpow(&a, &p.m) * inverse(&x.modpow(&b, &p.m), &p.m)? % &p.m;
        if y.modpow(&e, &p.m) != x {
            return Err(Error::ProtocolAborted("the combined signature is wrong"));
        }
        Ok(ThresholdStep::Done(Zeroizing::new(fixed(&y, l)), None))
    });
    Ok((Box::new(state), sent))
}

struct Alg;

impl Threshold for Alg {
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
        let (m, order) = modulus(secret)?;
        let d = inverse(&E.into(), &order)?;
        deal(&m, &order, d, t, n, rng)
    }

    fn start(&self, session: &ThresholdSession, rng: &mut dyn EntropySource) -> Result<Started> {
        nextssl_core::check_threshold(session.t.into(), session.n.into(), MAX_N)?;
        nextssl_core::check_party(session.party.into(), session.n.into())?;
        match session.op {
            ThresholdOp::Dkg => Err(Error::Unsupported),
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
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let keep = |_: usize, _: &mut Vec<u8>| {};
        // two safe primes made with OpenSSL
        let secret = hex("ff1b2a74298daca360cd4d393aef423cba4e0c39ab810b42752b98b134bf8c92de4dc47468cb145017ac0e9dee3a53600b0546e4df78c428edbdc896691c8a1f8a34237b2f20cab8d3f3d63ec57122d1c992a22ef3bc99540e7d7dd14d6b8261bc46a404b8067ba47b185f14a1288699c84bb4e15720127af0575b39658112bf");
        let shares = Alg.split(&secret, 2, 3, &mut Stream(9)).unwrap();
        let data = *b"text";
        // the RSASSA-PKCS1-v1_5 signature that OpenSSL makes with this key
        let want = hex("59354097fd526aac33348d713a590605c65a345a811b48947fafb9bbee9aadc0cde422d3ad131eafcbfea8937f00d90328a7e6a31150e4ba6de4a3ed6801773755fddc57c0ed81c5ec83466ac61f9b4aa0efdec385672a92996a4d9a7cd914b9e77a72b393b60362eb3c44b02004f90ac1aaccb6f5c3a4f9f22548e88a2cdb06");
        let put = |p: u16| input(shares[usize::from(p) - 1].as_bytes(), &data);
        for who in [&[1u16, 2][..], &[3, 1], &[1, 2, 3]] {
            for out in run(ThresholdOp::Sign, who, 2, 3, put, keep).unwrap() {
                assert_eq!(out, want);
            }
            let spoil = |_: usize, list: &mut Vec<u8>| list[20] ^= 1;
            assert!(run(ThresholdOp::Sign, who, 2, 3, put, spoil).is_err());
        }
        assert!(run(ThresholdOp::Sign, &[1], 2, 3, put, keep).is_err());
        let mut bad = secret.clone();
        bad[127] ^= 4;
        assert!(Alg.split(&bad, 2, 3, &mut Stream(9)).is_err());
    }
}
