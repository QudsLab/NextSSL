//! Adapter: `cggmp24` 0.7.0 (LFDT-Lockness, the CGGMP21/24 threshold ECDSA protocol; num-bigint backend) over
//! secp256k1, SHA-256, 128-bit security -> nextssl `Threshold`, interactive sessions only.
//!
//! # Sessions
//! * `Dkg` (threshold key generation, then auxiliary info generation): `session.input = u8 n_eid || eid || primes`.
//!   `eid` (1..=64 bytes) is the execution id: all parties use the same one, never twice. `primes` is empty (four safe
//!   primes are generated in `start`, which takes many minutes) or four records `u16be len || big-endian integer`:
//!   this party's own secret 1536-bit safe primes, generated earlier. They must be secret and never reused.
//! * `Sign`: `session.input = u8 n_eid || eid || u32be share_len || share || t ids (u16be, ascending) || message`.
//!   Exactly the `t` listed parties take part. Output: `r || s` (64 bytes, s as upstream returns it) over SHA-256 of
//!   the message.
//!
//! `start` returns the first bundle. Every `step` takes the concatenation of the bundles all other participants returned
//! in the previous round (own records and records for others are skipped) and returns the next bundle. A record is
//! `u8 phase || u16be from || u16be to (0 = all) || u32be len || message`.
//! **The caller must deliver records over authenticated channels, broadcast records identically to everybody, and
//! encrypt records with `to != 0`: they carry secret shares.** `from` is trusted as given.
//!
//! # How the upstream protocol is driven
//! The upstream state machines are not `Send` (they use `Rc` and `dyn Tracer`), so a session does not keep one. It
//! keeps the random seed and the received messages, and each step rebuilds the state machine and replays it. The
//! randomness comes from ChaCha20 seeded by the caller's `EntropySource`, so a replay repeats the same messages; a
//! replay that differs from what was already sent aborts the session. A step therefore costs all earlier steps again.
//! The seed and the stored messages are wiped on drop; ChaCha20 state inside `rand_chacha` is not.

use cggmp24::backend::Integer;
use cggmp24::key_refresh::PregeneratedPrimes;
use cggmp24::round_based::state_machine::{ProceedResult, StateMachine};
use cggmp24::round_based::{Incoming, MessageDestination, MessageType, Outgoing};
use cggmp24::signing::Signature;
use cggmp24::suite::{Secp256k1, SecurityLevel128 as Level};
use cggmp24::{DataToSign, ExecutionId, IncompleteKeyShare, KeyShare};
use nextssl_core::{
    check_party, check_threshold, EntropySource, Error, Params, Result, Threshold, ThresholdOp,
    ThresholdSession, ThresholdState, ThresholdStep, Zeroizing,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::de::DeserializeOwned;
use serde::Serialize;

const MAX_PARTIES: usize = 16;
const MAX_EID: usize = 64;
const HEADER: usize = 9;
/// Largest input or bundle; the proofs of 16 parties stay below this.
const MAX_INPUT: usize = 1 << 25;

const KEYGEN: u8 = 1;
const AUX: u8 = 2;
const SIGN: u8 = 3;

type Secret = Zeroizing<Vec<u8>>;

fn bad(what: &'static str) -> Error {
    Error::InvalidInput(what)
}

fn aborted(_: impl core::fmt::Debug) -> Error {
    Error::ProtocolAborted("cggmp24 protocol failed")
}

/// What the current phase computes, with everything needed to rebuild its state machine.
enum Phase {
    Keygen { primes: [Secret; 4] },
    Aux { primes: [Secret; 4], core: Secret },
    Sign { share: Secret, message: Secret },
}

impl Phase {
    fn tag(&self) -> u8 {
        match self {
            Phase::Keygen { .. } => KEYGEN,
            Phase::Aux { .. } => AUX,
            Phase::Sign { .. } => SIGN,
        }
    }
}

struct Session {
    /// Ids of the participants, ascending; the protocol index of a party is its position here.
    ids: Vec<u16>,
    party: u16,
    t: u16,
    eid: Vec<u8>,
    phase: Phase,
    seed: Zeroizing<[u8; 32]>,
    /// Messages of this phase received so far: sender position, is broadcast, serialized message.
    inbox: Vec<(u16, bool, Secret)>,
    /// Records of this phase already returned to the caller.
    sent: Vec<Secret>,
}

/// Runs `sm` over the stored messages. Returns everything it sends and its output, if it finished.
fn drive<S: StateMachine>(mut sm: S, s: &Session) -> Result<(Vec<Secret>, Option<S::Output>)>
where
    S::Msg: Serialize + DeserializeOwned,
{
    let mut inbox = s.inbox.iter().enumerate();
    let mut sent = Vec::new();
    loop {
        match sm.proceed() {
            ProceedResult::SendMsg(Outgoing { recipient, msg }) => {
                let to = match recipient {
                    MessageDestination::AllParties => 0,
                    MessageDestination::OneParty(i) => *s
                        .ids
                        .get(usize::from(i))
                        .ok_or(Error::Backend("unknown recipient"))?,
                };
                let body = Zeroizing::new(
                    serde_json::to_vec(&msg).map_err(|_| Error::Backend("cannot serialize"))?,
                );
                let len = u32::try_from(body.len()).map_err(|_| Error::Backend("too long"))?;
                let mut record = Zeroizing::new(Vec::with_capacity(HEADER + body.len()));
                record.push(s.phase.tag());
                record.extend_from_slice(&s.party.to_be_bytes());
                record.extend_from_slice(&to.to_be_bytes());
                record.extend_from_slice(&len.to_be_bytes());
                record.extend_from_slice(&body);
                sent.push(record);
            }
            ProceedResult::NeedsOneMoreMessage => {
                let Some((id, (sender, broadcast, body))) = inbox.next() else {
                    return Ok((sent, None));
                };
                let msg: S::Msg =
                    serde_json::from_slice(body).map_err(|_| bad("malformed protocol message"))?;
                sm.received_msg(Incoming {
                    id: id as u64,
                    sender: *sender,
                    msg_type: if *broadcast {
                        MessageType::Broadcast
                    } else {
                        MessageType::P2P
                    },
                    msg,
                })
                .map_err(|_| Error::ProtocolAborted("unexpected protocol message"))?;
            }
            ProceedResult::Yielded => {}
            ProceedResult::Output(out) => return Ok((sent, Some(out))),
            ProceedResult::Error(e) => return Err(aborted(e)),
        }
    }
}

fn primes(p: &[Secret; 4]) -> Result<PregeneratedPrimes<Level>> {
    let p = [0, 1, 2, 3].map(|i| Integer::from_bytes_msf(&p[i]));
    PregeneratedPrimes::try_from(p).map_err(|_| bad("a prime is shorter than 1536 bits"))
}

enum Outcome {
    Core(Secret),
    Done(Secret),
}

impl Session {
    fn eid(&self, label: &str) -> Vec<u8> {
        [&self.eid[..], label.as_bytes()].concat()
    }

    fn index(&self) -> Result<u16> {
        self.ids
            .iter()
            .position(|&id| id == self.party)
            .and_then(|i| u16::try_from(i).ok())
            .ok_or(bad("this party is not a participant"))
    }

    /// Rebuilds the state machine of the current phase and replays it.
    fn run(&self) -> Result<(Vec<Secret>, Option<Outcome>)> {
        let i = self.index()?;
        let n = u16::try_from(self.ids.len()).map_err(|_| bad("too many parties"))?;
        let mut rng = ChaCha20Rng::from_seed(*self.seed);
        match &self.phase {
            Phase::Keygen { .. } => {
                let eid = self.eid("/keygen");
                let sm = cggmp24::keygen::<Secp256k1>(ExecutionId::new(&eid), i, n)
                    .set_threshold(self.t)
                    .into_state_machine(&mut rng);
                let (sent, out) = drive(sm, self)?;
                let out = match out {
                    Some(share) => {
                        let share = share.map_err(aborted)?;
                        Some(Outcome::Core(Zeroizing::new(
                            serde_json::to_vec(&share)
                                .map_err(|_| Error::Backend("cannot serialize"))?,
                        )))
                    }
                    None => None,
                };
                Ok((sent, out))
            }
            Phase::Aux { primes: p, core } => {
                let eid = self.eid("/aux");
                let sm = cggmp24::aux_info_gen::<Level>(ExecutionId::new(&eid), i, n, primes(p)?)
                    .into_state_machine(&mut rng);
                let (sent, out) = drive(sm, self)?;
                let out = match out {
                    Some(aux) => {
                        let aux = aux.map_err(aborted)?;
                        let core: IncompleteKeyShare<cggmp24::generic_ec::curves::Secp256k1> =
                            serde_json::from_slice(core)
                                .map_err(|_| Error::Backend("cannot read the key share"))?;
                        let share: KeyShare<Secp256k1> =
                            KeyShare::from_parts((core, aux)).map_err(aborted)?;
                        Some(Outcome::Done(Zeroizing::new(
                            serde_json::to_vec(&share)
                                .map_err(|_| Error::Backend("cannot serialize"))?,
                        )))
                    }
                    None => None,
                };
                Ok((sent, out))
            }
            Phase::Sign { share, message } => {
                let share: KeyShare<Secp256k1> = serde_json::from_slice(share)
                    .map_err(|_| bad("not a key share of this scheme"))?;
                let eid = self.eid("/sign");
                // key generation indexes are the party ids minus one
                let keygen: Vec<u16> = self.ids.iter().map(|id| id - 1).collect();
                let data = DataToSign::<Secp256k1>::digest(message);
                let sm = cggmp24::signing(ExecutionId::new(&eid), i, &keygen, &share)
                    .sign_sync(&mut rng, &data);
                let (sent, out) = drive(sm, self)?;
                let out = match out {
                    Some(sig) => {
                        let sig: Signature<Secp256k1> = sig.map_err(aborted)?;
                        sig.verify(&share.core.shared_public_key, &data)
                            .map_err(aborted)?;
                        let mut bytes = Zeroizing::new(vec![0; 64]);
                        sig.write_to_slice(&mut bytes);
                        Some(Outcome::Done(bytes))
                    }
                    None => None,
                };
                Ok((sent, out))
            }
        }
    }

    /// Stores the records addressed to this party.
    fn receive(&mut self, mut msg: &[u8]) -> Result<usize> {
        if msg.len() > MAX_INPUT {
            return Err(bad("bundle too long"));
        }
        let before = self.inbox.len();
        while !msg.is_empty() {
            if msg.len() < HEADER {
                return Err(bad("truncated record"));
            }
            let (h, rest) = msg.split_at(HEADER);
            let from = u16::from_be_bytes([h[1], h[2]]);
            let to = u16::from_be_bytes([h[3], h[4]]);
            let len = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) as usize;
            if len > rest.len() {
                return Err(bad("truncated record"));
            }
            let (body, rest) = rest.split_at(len);
            msg = rest;
            if from == self.party || (to != 0 && to != self.party) {
                continue;
            }
            if h[0] != self.phase.tag() {
                return Err(Error::ProtocolAborted("record of another phase"));
            }
            let sender = self
                .ids
                .iter()
                .position(|&id| id == from)
                .and_then(|i| u16::try_from(i).ok())
                .ok_or(Error::ProtocolAborted("sender is not a participant"))?;
            self.inbox
                .push((sender, to == 0, Zeroizing::new(body.to_vec())));
        }
        Ok(self.inbox.len() - before)
    }

    /// Replays the phase, returns what is new, and moves on when a phase is complete.
    fn advance(mut self) -> Result<(Option<Self>, Secret, Option<Secret>)> {
        let mut bundle = Zeroizing::new(Vec::new());
        loop {
            let (sent, out) = self.run()?;
            let old = self.sent.len();
            if sent.len() < old || sent[..old].iter().zip(&self.sent).any(|(a, b)| **a != **b) {
                return Err(Error::ProtocolAborted("replay differs from what was sent"));
            }
            for record in &sent[old..] {
                bundle.extend_from_slice(record);
            }
            self.sent = sent;
            match out {
                None => return Ok((Some(self), bundle, None)),
                Some(Outcome::Done(bytes)) => return Ok((None, bundle, Some(bytes))),
                Some(Outcome::Core(core)) => {
                    let Phase::Keygen { primes } = self.phase else {
                        return Err(Error::Backend("unexpected phase"));
                    };
                    self.phase = Phase::Aux { primes, core };
                    self.inbox.clear();
                    self.sent.clear();
                }
            }
        }
    }
}

impl ThresholdState for Session {
    fn step(mut self: Box<Self>, msg: &[u8]) -> Result<ThresholdStep> {
        if self.receive(msg)? == 0 {
            return Err(Error::ProtocolAborted("no message for this party"));
        }
        let (next, bundle, done) = self.advance()?;
        match (next, done) {
            (Some(next), None) => {
                if bundle.is_empty() {
                    return Err(Error::ProtocolAborted("round is incomplete"));
                }
                Ok(ThresholdStep::Send(Box::new(next), bundle.to_vec()))
            }
            (None, Some(out)) => Ok(ThresholdStep::Done(
                out,
                (!bundle.is_empty()).then(|| bundle.to_vec()),
            )),
            _ => Err(Error::Backend("inconsistent session")),
        }
    }
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if b.len() < n {
        return Err(bad("input too short"));
    }
    let (head, rest) = b.split_at(n);
    *b = rest;
    Ok(head)
}

fn read_primes(mut b: &[u8], rng: &mut ChaCha20Rng) -> Result<[Secret; 4]> {
    if b.is_empty() {
        let generated: [Integer; 4] = PregeneratedPrimes::<Level>::generate(rng).into();
        return Ok(generated.map(|p| Zeroizing::new(p.to_bytes_msf())));
    }
    let mut out: [Secret; 4] = Default::default();
    for slot in &mut out {
        let len = take(&mut b, 2)?;
        let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
        if len > 512 {
            return Err(bad("prime too long"));
        }
        *slot = Zeroizing::new(take(&mut b, len)?.to_vec());
    }
    if !b.is_empty() {
        return Err(bad("trailing bytes after the primes"));
    }
    primes(&out)?;
    Ok(out)
}

struct Alg;

impl Threshold for Alg {
    fn max_parties(&self) -> usize {
        MAX_PARTIES
    }

    fn start(
        &self,
        session: &ThresholdSession,
        rng: &mut dyn EntropySource,
    ) -> Result<(Box<dyn ThresholdState>, Vec<u8>)> {
        let (t, n, party) = (session.t, session.n, session.party);
        check_threshold(usize::from(t), usize::from(n), MAX_PARTIES)?;
        check_party(usize::from(party), usize::from(n))?;
        if t < 2 {
            return Err(bad("cggmp24 needs t >= 2"));
        }
        let mut input: &[u8] = &session.input;
        if input.len() > MAX_INPUT {
            return Err(bad("input too long"));
        }
        let len = usize::from(take(&mut input, 1)?[0]);
        if len == 0 || len > MAX_EID {
            return Err(bad("the execution id has 1..=64 bytes"));
        }
        let eid = take(&mut input, len)?.to_vec();
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill(&mut seed[..])?;
        let (ids, phase) = match session.op {
            ThresholdOp::Dkg => {
                // a separate seed for the prime generation
                let mut s = Zeroizing::new([0; 32]);
                rng.fill(&mut s[..])?;
                let primes = read_primes(input, &mut ChaCha20Rng::from_seed(*s))?;
                ((1..=n).collect::<Vec<_>>(), Phase::Keygen { primes })
            }
            ThresholdOp::Sign => {
                let len = take(&mut input, 4)?;
                let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
                let share = Zeroizing::new(take(&mut input, len)?.to_vec());
                let ids: Vec<u16> = take(&mut input, 2 * usize::from(t))?
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                if ids.windows(2).any(|w| w[0] >= w[1]) || ids.iter().any(|&i| i < 1 || i > n) {
                    return Err(bad("signer ids must be ascending and in 1..=n"));
                }
                let key: KeyShare<Secp256k1> = serde_json::from_slice(&share)
                    .map_err(|_| bad("not a key share of this scheme"))?;
                if key.core.i != party - 1
                    || key.core.public_shares.len() != usize::from(n)
                    || key.core.vss_setup.as_ref().map(|v| v.min_signers) != Some(t)
                {
                    return Err(bad("the key share belongs to another party, t or n"));
                }
                let message = Zeroizing::new(input.to_vec());
                (ids, Phase::Sign { share, message })
            }
        };
        let session = Session {
            ids,
            party,
            t,
            eid,
            phase,
            seed,
            inbox: Vec::new(),
            sent: Vec::new(),
        };
        session.index()?;
        let (next, bundle, _) = session.advance()?;
        let next = next.ok_or(Error::Backend("finished without messages"))?;
        Ok((Box::new(next), bundle.to_vec()))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Threshold>> {
    Ok(Box::new(Alg))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stream(u64);
    impl EntropySource for Stream {
        fn fill(&mut self, d: &mut [u8]) -> Result<()> {
            for b in d {
                self.0 = self
                    .0
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *b = (self.0 >> 56) as u8;
            }
            Ok(())
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        let s = if s.len() % 2 == 1 {
            format!("0{s}")
        } else {
            s.to_string()
        };
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn session(op: ThresholdOp, party: u16, input: Vec<u8>) -> ThresholdSession {
        ThresholdSession {
            op,
            party,
            t: 2,
            n: 3,
            input: Zeroizing::new(input),
        }
    }

    /// Runs all sessions, delivering every bundle to everybody, until all are done.
    fn run(op: ThresholdOp, inputs: &[(u16, Vec<u8>)]) -> Vec<Vec<u8>> {
        let mut states = Vec::new();
        let mut wire = Vec::new();
        for (party, input) in inputs {
            let (state, out) = Alg
                .start(
                    &session(op, *party, input.clone()),
                    &mut Stream(u64::from(*party)),
                )
                .unwrap();
            states.push(state);
            wire.extend(out);
        }
        loop {
            let (mut next, mut bundle, mut done) = (Vec::new(), Vec::new(), Vec::new());
            for state in states {
                match state.step(&wire).unwrap() {
                    ThresholdStep::Send(state, out) => {
                        next.push(state);
                        bundle.extend(out);
                    }
                    ThresholdStep::Done(out, _) => done.push(out.to_vec()),
                }
            }
            if next.is_empty() {
                return done;
            }
            assert!(done.is_empty());
            states = next;
            wire = bundle;
        }
    }

    /// 2-of-3 key generation and signing, with the test primes the upstream repository ships
    /// (`test-data/pregenerated_primes.json`, public: never use them for a real key).
    #[test]
    #[cfg_attr(
        any(target_family = "wasm", miri),
        ignore = "deep test (about 100 s native, unoptimised): run with --ignored"
    )]
    fn dkg_and_sign() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("upstream/test-data/pregenerated_primes.json"))
                .unwrap();
        let primes: Vec<Vec<u8>> = json["primes_1536bits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| unhex(p["value"].as_str().unwrap()))
            .collect();
        let inputs: Vec<(u16, Vec<u8>)> = (1u16..=3)
            .map(|party| {
                let mut input = vec![4];
                input.extend_from_slice(b"test");
                for p in &primes[usize::from(party - 1) * 4..][..4] {
                    input.extend_from_slice(&u16::try_from(p.len()).unwrap().to_be_bytes());
                    input.extend_from_slice(p);
                }
                (party, input)
            })
            .collect();
        let shares = run(ThresholdOp::Dkg, &inputs);
        let keys: Vec<KeyShare<Secp256k1>> = shares
            .iter()
            .map(|s| serde_json::from_slice(s).unwrap())
            .collect();
        assert!(keys
            .iter()
            .all(|k| k.core.shared_public_key == keys[0].core.shared_public_key));

        let message = b"threshold ecdsa";
        let sign_input = |party: u16| {
            let share = &shares[usize::from(party - 1)];
            let mut input = vec![6];
            input.extend_from_slice(b"sign-1");
            input.extend_from_slice(&u32::try_from(share.len()).unwrap().to_be_bytes());
            input.extend_from_slice(share);
            for id in [1u16, 3] {
                input.extend_from_slice(&id.to_be_bytes());
            }
            input.extend_from_slice(message);
            (party, input)
        };
        let sigs = run(ThresholdOp::Sign, &[sign_input(1), sign_input(3)]);
        assert_eq!(sigs[0], sigs[1]);
        let sig = Signature::<Secp256k1>::read_from_slice(&sigs[0]).unwrap();
        let data = DataToSign::<Secp256k1>::digest(message);
        sig.verify(&keys[0].core.shared_public_key, &data).unwrap();
        let other = DataToSign::<Secp256k1>::digest(b"other");
        assert!(sig.verify(&keys[0].core.shared_public_key, &other).is_err());

        // refused: a party outside the signer set, a wrong threshold, an empty bundle
        assert!(Alg
            .start(
                &session(ThresholdOp::Sign, 2, sign_input(2).1),
                &mut Stream(1)
            )
            .is_err());
        let (state, _) = Alg
            .start(
                &session(ThresholdOp::Sign, 1, sign_input(1).1),
                &mut Stream(1),
            )
            .unwrap();
        assert!(state.step(&[]).is_err());
        let mut one = session(ThresholdOp::Sign, 1, sign_input(1).1);
        one.t = 1;
        assert!(Alg.start(&one, &mut Stream(1)).is_err());
    }
}
