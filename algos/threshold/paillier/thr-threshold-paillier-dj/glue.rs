//! Threshold Paillier decryption (Damgard, Jurik, PKC 2001; Fouque, Poupard, Stern 2000), s = 1. The scheme steps
//! follow the paper, section 4.1 (same scheme as niclabs/tcpaillier); the big-number or group arithmetic is the crate
//! named in algo.toml. The secret is `p || q`, two safe primes of the same length. Operation Sign is the joint
//! decryption: input `u32be(share_len) || share || ciphertext`, one round between at least t parties; the output is the
//! plaintext number, big-endian with the length of the modulus.

use nextssl_core::{
    EntropySource, Error, Len, Params, Result, Share, Threshold, ThresholdOp, ThresholdSession,
    ThresholdState, ThresholdStep, Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-thr-threshold-paillier-dj-v1";
const MAX_N: usize = 32;
const SHARE: Len = Len::range(3, 1 << 16);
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

/// Encrypts a number below the modulus (both big-endian): (1 + n m) r^n modulo n^2.
pub fn encrypt(modulus: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let (n, m) = (BigUint::from_bytes_be(modulus), BigUint::from_bytes_be(msg));
    if !(MIN..=MAX).contains(&n.bits()) || m >= n {
        return Err(Error::InvalidInput(
            "the message must be smaller than the modulus",
        ));
    }
    let n2 = &n * &n;
    let r = random(modulus.len() + 16, rng)? % &n;
    Ok(fixed(
        &((&n * m + 1u8) * r.modpow(&n, &n2) % &n2),
        2 * modulus.len(),
    ))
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
    let modulus = p.m.sqrt();
    let l = p.m.bits().div_ceil(8);
    if &modulus * &modulus != p.m || !(MIN / 4..=MAX / 4).contains(&l) {
        return Err(Error::InvalidInput("the modulus has a bad size"));
    }
    Len::fixed(l).check("ct", data.len())?;
    let x = BigUint::from_bytes_be(data);
    if x >= p.m || inverse(&x, &p.m).is_err() {
        return Err(Error::InvalidInput("not a ciphertext"));
    }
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
        // w = (1 + n)^(4 n!^2 m) modulo n^2
        let k = &delta * &delta * 4u8;
        if &w % &modulus != num(1) {
            return Err(Error::ProtocolAborted("the combined result is wrong"));
        }
        let m = (w - 1u8) / &modulus * inverse(&(k % &modulus), &modulus)? % &modulus;
        Ok(ThresholdStep::Done(Zeroizing::new(fixed(&m, l / 2)), None))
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
        // d = 0 modulo the order of the n-th powers and 1 modulo n
        let d = &order * inverse(&(&order % &m), &m)?;
        deal(&(&m * &m), &(&m * order), d, t, n, rng)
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
        let secret = hex("dbe86ddb7691fe829911eeb89bef5c97f1515644a3443fdd64b43c525fcbf2b93f14748b38c119526be56dca0dc9888bd93821f8a309d5abf84c5be2701f3737b2fef45dbc06af0e629e4da3e49fe88f9aebe5c256ab4a54f178e3c5fde7066cf990d90c921042c0de1d90b5096590493707bc9d695b3c80ee97ddda03bc51a7");
        let shares = Alg.split(&secret, 2, 3, &mut Stream(9)).unwrap();
        let n = hex("99c29ee9a5daac0e8a5e43b396572cfc46db300bedb3f1c1d5bbd67726c41416ea00852e371cd05f9c39b9411e2d9d25ca99438aca4ff2127eee283ea2c32f30dfa419289b490b42a53cec8c5044cb11b353b274d3495d3d9786017df5a0d6c226c89af9a5e83b78d2410329607e3420285e76bd09786ac3652dca9936396be1");
        let want = [&[0; 117], &b"secret text"[..]].concat();
        let own = encrypt(&n, b"secret text", &mut Stream(3)).unwrap();
        assert_eq!(
            run(
                ThresholdOp::Sign,
                &[1, 2],
                2,
                3,
                |p| input(shares[usize::from(p) - 1].as_bytes(), &own),
                keep
            )
            .unwrap()[0],
            want
        );
        // made by the separate Python implementation
        let data = hex("021f30d93a80567c5293d399e135ac846742c9f8a484478b15fb0a8664eb5a6075d113474287480ea0e93cc319981ed5b9fca1342a91666e40ea574429ebe36f63c3d76585926f1ba993df0a3c65f0f5e12c37481d8662eb589be60eafd2cc25b1ebe5d42acf03bd049601c84304ef6a5d5d0035b9c9ce6e125912096eedd7e680977e449a40c3794bacfcf9ca6178df9e472bc0e8e5ce72315381ec6f4258728a8b7c30687ccb9dd09b0f3fe03e909e885d22ab7e18433293d9932cd592ec56b3e7a792c0b4902aae0387263a315679805558d46b0466bc088fbf53f27a51caa5cc53192131161eab0b1f8a06d1412361d0098c9e4fd404e4abd5de7ba9f292");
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
