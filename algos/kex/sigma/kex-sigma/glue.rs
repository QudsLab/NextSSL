//! SIGMA key exchange with X25519 and Ed25519. Follows the basic SIGMA protocol of the paper. g^x; then g^y, B,
//! SIG_B(g^x, g^y), MAC(B); then A, SIG_A(g^y, g^x), MAC(A). The signed text starts with the role, the keys come from
//! HKDF-SHA-256 (label `nextssl-kex-sigma-v1`), one MAC key for each direction: these encodings are ours. Private keys
//! are Ed25519 seeds. Party 1 starts. A session is started with t = n = 2 and the operation `Dkg`; its input is the own
//! private key followed by the public key of the peer; the output is the session key.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use nextssl_core::{
    EntropySource, Error, Len, Params, Result, Threshold, ThresholdOp, ThresholdSession,
    ThresholdState, ThresholdStep, Zeroizing,
};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

/// The input of a session.
const INPUT: Len = Len::fixed(64);

type Step = Box<dyn FnOnce(&[u8]) -> Result<ThresholdStep> + Send>;
type Started = (Box<dyn ThresholdState>, Vec<u8>);

struct Wait(Step);

impl ThresholdState for Wait {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<ThresholdStep> {
        (self.0)(msg)
    }
}

fn wait(
    f: impl FnOnce(&[u8]) -> Result<ThresholdStep> + Send + 'static,
) -> Box<dyn ThresholdState> {
    Box::new(Wait(Box::new(f)))
}

/// Identity (an Ed25519 key), signature and MAC.
const PROOF: usize = 32 + 64 + 32;

/// The session key and the MAC keys of both roles.
type Keys = [Zeroizing<[u8; 32]>; 3];

fn keys(own: &StaticSecret, peer: &[u8; 32]) -> Result<Keys> {
    let z = own.diffie_hellman(&XPublic::from(*peer));
    if !z.was_contributory() {
        return Err(Error::InvalidInput("low-order point"));
    }
    let mut okm = Zeroizing::new([0u8; 96]);
    let h = hkdf::Hkdf::<Sha256>::new(None, z.as_bytes());
    h.expand(b"nextssl-kex-sigma-v1", &mut okm[..])
        .map_err(|_| Error::Backend("hkdf"))?;
    let part = |i: usize| {
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&okm[32 * i..32 * (i + 1)]);
        k
    };
    Ok([part(0), part(1), part(2)])
}

fn mac(key: &[u8; 32], id: &[u8]) -> Result<Hmac<Sha256>> {
    let mut h =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| Error::Backend("hmac key"))?;
    h.update(id);
    Ok(h)
}

fn prove(own: &SigningKey, text: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    let id = own.verifying_key().to_bytes();
    let tag = mac(key, &id)?.finalize().into_bytes();
    Ok([&id[..], &own.sign(text).to_bytes(), &tag].concat())
}

fn check(peer: &VerifyingKey, proof: &[u8], text: &[u8], key: &[u8; 32]) -> Result<()> {
    let bad = Error::AuthenticationFailed;
    let (id, rest) = proof.split_at(32);
    let (sig, tag) = rest.split_at(64);
    let sig = ed25519_dalek::Signature::from_slice(sig).map_err(|_| Error::AuthenticationFailed)?;
    if id != peer.as_bytes()
        || peer.verify_strict(text, &sig).is_err()
        || mac(key, id)?.verify_slice(tag).is_err()
    {
        return Err(bad);
    }
    Ok(())
}

fn input(b: &[u8]) -> Result<(SigningKey, VerifyingKey)> {
    let (mut sk, mut pk) = (Zeroizing::new([0u8; 32]), [0u8; 32]);
    sk.copy_from_slice(&b[..32]);
    pk.copy_from_slice(&b[32..]);
    let peer = VerifyingKey::from_bytes(&pk)
        .map_err(|_| Error::InvalidInput("the public key of the peer"))?;
    Ok((SigningKey::from_bytes(&sk), peer))
}

fn ephemeral(rng: &mut dyn EntropySource) -> Result<(StaticSecret, [u8; 32])> {
    let mut b = Zeroizing::new([0u8; 32]);
    rng.fill(&mut b[..])?;
    let s = StaticSecret::from(*b);
    let p = XPublic::from(&s).to_bytes();
    Ok((s, p))
}

fn public(b: &[u8]) -> [u8; 32] {
    std::array::from_fn(|i| b[i])
}

fn initiator(b: &[u8], rng: &mut dyn EntropySource) -> Result<Started> {
    let (own, peer) = input(b)?;
    let (x, gx) = ephemeral(rng)?;
    let state = wait(move |m| {
        Len::fixed(32 + PROOF).check("message", m.len())?;
        let gy = public(m);
        let [ks, ki, kr] = keys(&x, &gy)?;
        check(
            &peer,
            &m[32..],
            &[&b"responder"[..], &gx, &gy].concat(),
            &kr,
        )?;
        let last = prove(&own, &[&b"initiator"[..], &gy, &gx].concat(), &ki)?;
        Ok(ThresholdStep::Done(Zeroizing::new(ks.to_vec()), Some(last)))
    });
    Ok((state, gx.to_vec()))
}

fn responder(b: &[u8], rng: &mut dyn EntropySource) -> Result<Started> {
    let (own, peer) = input(b)?;
    let (y, gy) = ephemeral(rng)?;
    let state = wait(move |m| {
        Len::fixed(32).check("message", m.len())?;
        let gx = public(m);
        let [ks, ki, kr] = keys(&y, &gx)?;
        let proof = prove(&own, &[&b"responder"[..], &gx, &gy].concat(), &kr)?;
        let next = wait(move |m| {
            Len::fixed(PROOF).check("message", m.len())?;
            check(&peer, m, &[&b"initiator"[..], &gy, &gx].concat(), &ki)?;
            Ok(ThresholdStep::Done(Zeroizing::new(ks.to_vec()), None))
        });
        Ok(ThresholdStep::Send(next, [&gy[..], &proof].concat()))
    });
    Ok((state, Vec::new()))
}

struct Alg;

impl Threshold for Alg {
    fn max_parties(&self) -> usize {
        2
    }

    fn start(&self, session: &ThresholdSession, rng: &mut dyn EntropySource) -> Result<Started> {
        if session.op != ThresholdOp::Dkg {
            return Err(Error::Unsupported);
        }
        if (session.t, session.n) != (2, 2) {
            return Err(Error::InvalidInput("the handshake has two parties"));
        }
        INPUT.check("input", session.input.len())?;
        match session.party {
            1 => initiator(&session.input, rng),
            2 => responder(&session.input, rng),
            _ => Err(Error::ProtocolAborted("party id outside 1..=n")),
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

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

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

    fn session(party: u16, input: &[u8]) -> ThresholdSession {
        ThresholdSession {
            op: ThresholdOp::Dkg,
            party,
            t: 2,
            n: 2,
            input: Zeroizing::new(input.to_vec()),
        }
    }

    /// Runs both sides; bit `spoil.1` of message `spoil.0` is changed. Returns both keys and all messages.
    #[allow(clippy::type_complexity)]
    fn run(
        a: &[u8],
        b: &[u8],
        ra: &mut dyn EntropySource,
        rb: &mut dyn EntropySource,
        spoil: Option<(usize, usize)>,
    ) -> Result<([Vec<u8>; 2], Vec<Vec<u8>>)> {
        let (sa, mut msg) = Alg.start(&session(1, a), ra)?;
        let (sb, none) = Alg.start(&session(2, b), rb)?;
        assert!(none.is_empty());
        let mut states = [Some(sa), Some(sb)];
        let mut keys = [None, None];
        let mut all = Vec::new();
        for turn in 1.. {
            all.push(msg.clone());
            if let Some((_, bit)) = spoil.filter(|s| s.0 + 1 == turn) {
                let at = bit / 8 % msg.len();
                msg[at] ^= 1 << (bit % 8);
            }
            let Some(s) = states[turn % 2].take() else {
                break;
            };
            match s.step(&msg)? {
                ThresholdStep::Send(s, m) => {
                    states[turn % 2] = Some(s);
                    msg = m;
                }
                ThresholdStep::Done(k, last) => {
                    keys[turn % 2] = Some(k.to_vec());
                    match last {
                        Some(m) => msg = m,
                        None => break,
                    }
                }
            }
        }
        Ok((keys.map(|k| k.expect("both sides finish")), all))
    }

    #[test]
    fn kat_json() {
        struct Fixed(Vec<u8>);
        impl EntropySource for Fixed {
            fn fill(&mut self, out: &mut [u8]) -> Result<()> {
                out.copy_from_slice(&self.0);
                Ok(())
            }
        }
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[n]);
            let (a, b) = (
                [h("a_sk_hex"), h("b_pk_hex")].concat(),
                [h("b_sk_hex"), h("a_pk_hex")].concat(),
            );
            let r = |s| run(&a, &b, &mut Fixed(h("x_hex")), &mut Fixed(h("y_hex")), s);
            let (keys, all) = r(None).unwrap();
            assert_eq!(keys, [h("ss_hex"), h("ss_hex")]);
            let want: Vec<Vec<u8>> = v["messages_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(unhex)
                .collect();
            assert_eq!(all, want);
            // bit 255 of an X25519 key is ignored by the function but signed
            for (m, bits) in [(0, 256), (1, 8 * 160), (2, 8 * 128)] {
                for bit in (0..bits).step_by(37) {
                    assert!(r(Some((m, bit))).is_err(), "{m} {bit}");
                }
            }
            let mut wrong = b.clone();
            wrong[32..].copy_from_slice(&h("b_pk_hex"));
            assert!(run(&a, &wrong, &mut Stream(1), &mut Stream(2), None).is_err());
        }
    }
}
