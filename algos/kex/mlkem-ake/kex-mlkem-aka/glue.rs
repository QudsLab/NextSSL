//! Kyber.AKE with ML-KEM-768. Follows avx2/kex.c of the Kyber reference repository. Port of kex_ake_initA,
//! kex_ake_sharedB and kex_ake_sharedA with ML-KEM-768 of FIPS 203 in place of round 3 Kyber: party 1 sends an
//! ephemeral key and a ciphertext for the static key of party 2; party 2 answers with ciphertexts for the ephemeral and
//! the static key of party 1; the session key is SHAKE256 of the three secrets, 32 bytes. The authentication is
//! implicit: a wrong peer or a changed message gives different keys, not an error. Private keys are 64-byte seeds. Not
//! KEMTLS, which uses the same idea inside TLS. Party 1 starts. A session is started with t = n = 2 and the operation
//! `Dkg`; its input is the own private key followed by the public key of the peer; the output is the session key.

use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport};
use nextssl_core::{
    EntropySource, Error, Len, Params, Result, Threshold, ThresholdOp, ThresholdSession,
    ThresholdState, ThresholdStep, Zeroizing,
};
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;

/// The input of a session.
const INPUT: Len = Len::fixed(1248);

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

const PK: usize = 1184;
const CT: usize = 1088;

fn public(b: &[u8]) -> Result<EncapsulationKey> {
    let k = b
        .try_into()
        .map_err(|_| Error::InvalidInput("ML-KEM key"))?;
    EncapsulationKey::new(&k)
        .map_err(|_| Error::InvalidInput("the ML-KEM public key failed validation"))
}

fn private(seed: &[u8]) -> Result<DecapsulationKey> {
    let s = seed
        .try_into()
        .map_err(|_| Error::InvalidInput("ML-KEM seed"))?;
    Ok(DecapsulationKey::from_seed(s))
}

fn open(sk: &DecapsulationKey, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let c = ct
        .try_into()
        .map_err(|_| Error::InvalidInput("ML-KEM ciphertext"))?;
    Ok(Zeroizing::new(sk.decapsulate(&c).to_vec()))
}

fn coins(rng: &mut dyn EntropySource) -> Result<Zeroizing<[u8; 32]>> {
    let mut m = Zeroizing::new([0u8; 32]);
    rng.fill(&mut m[..])?;
    Ok(m)
}

fn seal(pk: &EncapsulationKey, m: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let m = m[..]
        .try_into()
        .map_err(|_| Error::Backend("ML-KEM coins"))?;
    let (c, k) = pk.encapsulate_deterministic(&m);
    Ok((c.to_vec(), Zeroizing::new(k.to_vec())))
}

/// The session key from the secrets for the ephemeral key, the static key of party 1 and that of party 2.
fn finish(e: &[u8], a: &[u8], b: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut h = Shake256::default();
    [e, a, b].iter().for_each(|p| h.update(p));
    let mut out = Zeroizing::new(vec![0u8; 32]);
    h.finalize_xof().read(&mut out);
    out
}

fn initiator(b: &[u8], rng: &mut dyn EntropySource) -> Result<Started> {
    let (own, peer) = (private(&b[..64])?, public(&b[64..])?);
    let mut seed = Zeroizing::new([0u8; 64]);
    rng.fill(&mut seed[..])?;
    let e = private(&seed[..])?;
    let (ct, tk) = seal(&peer, &*coins(rng)?)?;
    let first = [&e.encapsulation_key().to_bytes()[..], &ct].concat();
    let state = wait(move |m| {
        Len::fixed(2 * CT).check("message", m.len())?;
        Ok(ThresholdStep::Done(
            finish(&open(&e, &m[..CT])?, &open(&own, &m[CT..])?, &tk),
            None,
        ))
    });
    Ok((state, first))
}

fn responder(b: &[u8], rng: &mut dyn EntropySource) -> Result<Started> {
    let (own, peer) = (private(&b[..64])?, public(&b[64..])?);
    let (r1, r2) = (coins(rng)?, coins(rng)?);
    let state = wait(move |m| {
        Len::fixed(PK + CT).check("message", m.len())?;
        let (c1, k1) = seal(&public(&m[..PK])?, &r1)?;
        let (c2, k2) = seal(&peer, &r2)?;
        let key = finish(&k1, &k2, &open(&own, &m[PK..])?);
        Ok(ThresholdStep::Done(key, Some([c1, c2].concat())))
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
    fn handshake() {
        let key = |n: u8| {
            (
                vec![n; 64],
                private(&[n; 64])
                    .unwrap()
                    .encapsulation_key()
                    .to_bytes()
                    .to_vec(),
            )
        };
        let ((a, pa), (b, pb)) = (key(1), key(2));
        let (ia, ib) = ([&a[..], &pb].concat(), [&b[..], &pa].concat());
        let go = |ia: &[u8], ib: &[u8], s| run(ia, ib, &mut Stream(1), &mut Stream(2), s);
        let (k, all) = go(&ia, &ib, None).unwrap();
        assert_eq!(k[0], k[1]);
        assert_eq!([all[0].len(), all[1].len()], [PK + CT, 2 * CT]);
        for s in [(0, 8 * PK + 3), (1, 5), (1, 8 * CT + 9)] {
            let (k, _) = go(&ia, &ib, Some(s)).unwrap();
            assert_ne!(k[0], k[1]);
        }
        // the peer has another static key
        let (k, _) = go(&ia, &[&key(3).0[..], &pa].concat(), None).unwrap();
        assert_ne!(k[0], k[1]);
        assert!(go(&ia[1..], &ib, None).is_err());
    }
}
