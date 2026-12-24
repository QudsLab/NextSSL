//! Rosenpass (protocol version 03), the post-quantum key exchange for WireGuard. Follows
//! rosenpass/src/protocol/protocol.rs of https://github.com/rosenpass/rosenpass commit e8356f657b0b (MIT OR
//! Apache-2.0). Classic McEliece 460896 (the version of NIST round 3 with plaintext confirmation, mceliece460896pc) for
//! the long-term keys, ML-KEM-512 for the ephemeral key, ChaCha20-Poly1305 and SHAKE256. The input is own private key
//! || own public key || peer public key || pre-shared key (32 bytes, zero for none). Four messages: InitHello,
//! RespHello, InitConf and the empty data message that confirms. The session key is the WireGuard pre-shared key of
//! Rosenpass. Cookies (protection against load) and retransmission belong to the transport and are not part of this
//! code; the cookie field is zero. Party 1 starts. A session is started with t = n = 2 and the operation `Dkg`; its
//! input is the own private key followed by the public key of the peer; the output is the session key.

use chacha20poly1305::{aead::AeadInOut, ChaCha20Poly1305, KeyInit, XChaCha20Poly1305};
use nextssl_core::{Ciphertext, Kem, PrivateKey, PublicKey, Seed, SharedSecret};
use nextssl_core::{
    EntropySource, Error, Len, Params, Result, Threshold, ThresholdOp, ThresholdSession,
    ThresholdState, ThresholdStep, Zeroizing,
};
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;

/// The input of a session.
const INPUT: Len = Len::fixed(1061960);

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

const SK: usize = 13608;
const PK: usize = 524_160;
const CT: usize = 188;
const EPK: usize = 800;
const ECT: usize = 768;
const TAG: usize = 16;
const PIDI: usize = 32 + TAG;
const BISCUIT: usize = 24 + 32 + 12 + 32 + TAG;
/// Type and reserved bytes in front, MAC and cookie behind every payload.
const HEAD: usize = 4;
const TAIL: usize = 32;

type Key = Zeroizing<[u8; 32]>;
type StaticKem = Box<dyn Kem>;

/// A shared secret and its ciphertext.
struct Sealed {
    ct: Vec<u8>,
    ss: Zeroizing<Vec<u8>>,
}

fn static_kem() -> Result<StaticKem> {
    nextssl_algo_mceliece460896pc::new(&Params::new())
}

fn ephemeral_kem() -> Result<StaticKem> {
    nextssl_algo_ml_kem_512::new(&Params::new())
}

fn hash(k: &[u8; 32], v: &[u8]) -> Key {
    let mut h = Shake256::default();
    h.update(k);
    h.update(v);
    let mut out = Zeroizing::new([0u8; 32]);
    h.finalize_xof().read(&mut out[..]);
    out
}

/// The hash domain below the protocol domain with these labels.
fn domain(labels: &[&str]) -> Key {
    let p = hash(
        &[0; 32],
        b"Rosenpass v1 mceliece460896 ML-KEM-512 ChaChaPoly1305 SHAKE256",
    );
    labels.iter().fold(p, |k, l| hash(&k, l.as_bytes()))
}

fn extract(label: &str) -> Key {
    domain(&["chaining key extract", label])
}

fn peer_id(pk: &[u8]) -> Key {
    hash(&domain(&["peer id"]), pk)
}

fn mac(pk: &[u8], msg: &[u8]) -> [u8; 16] {
    let t = hash(&hash(&domain(&["mac"]), pk), msg);
    core::array::from_fn(|i| t[i])
}

/// Adds the type and the MAC for the receiver.
fn envelope(kind: u8, payload: &[&[u8]], receiver: &[u8]) -> Vec<u8> {
    let mut m = vec![kind, 0, 0, 0];
    payload.iter().for_each(|p| m.extend_from_slice(p));
    let t = mac(receiver, &m);
    m.extend_from_slice(&t);
    m.extend_from_slice(&[0; 16]);
    m
}

/// Checks length, type and MAC; returns the payload.
fn payload<'a>(kind: u8, m: &'a [u8], n: usize, own: &[u8]) -> Result<&'a [u8]> {
    Len::fixed(HEAD + n + TAIL).check("message", m.len())?;
    if m[0] != kind {
        return Err(Error::ProtocolAborted("unexpected message type"));
    }
    let end = HEAD + n;
    if !nextssl_core::ct_eq(&mac(own, &m[..end]), &m[end..end + 16]) {
        return Err(Error::AuthenticationFailed);
    }
    Ok(&m[HEAD..end])
}

/// The secret both roles mix in: pre-shared key and both public keys (no WireGuard keys, no additional data).
fn context(psk: &[u8], initiator: &[u8], responder: &[u8]) -> Key {
    let part = |role: &str, value: &[u8]| {
        let ad = domain(&["context", "additional data", "user", role]);
        hash(
            &hash(&domain(&["context", "protocol context", role]), value),
            &ad[..],
        )
    };
    let out = domain(&["context", "protocol context", "output"]);
    let k = hash(&out, &part("common", psk)[..]);
    let k = hash(&k, &part("initiator", initiator)[..]);
    hash(&k, &part("responder", responder)[..])
}

fn aead(k: &Key) -> Result<ChaCha20Poly1305> {
    ChaCha20Poly1305::new_from_slice(&k[..]).map_err(|_| Error::Backend("ChaCha20-Poly1305 key"))
}

fn open(k: &Key, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut b = Zeroizing::new(ct.to_vec());
    aead(k)?
        .decrypt_in_place(&[0; 12].into(), b"", &mut *b)
        .map_err(|_| Error::AuthenticationFailed)?;
    Ok(b)
}

fn seal(k: &Key, pt: &[u8]) -> Result<Vec<u8>> {
    let mut b = pt.to_vec();
    aead(k)?
        .encrypt_in_place(&[0; 12].into(), b"", &mut b)
        .map_err(|_| Error::Backend("ChaCha20-Poly1305"))?;
    Ok(b)
}

/// The chaining key.
struct Chain(Key);

impl Chain {
    fn new(responder: &[u8]) -> Self {
        Self(hash(&domain(&["chaining key init"]), responder))
    }

    fn mix(&mut self, v: &[u8]) {
        self.0 = hash(&hash(&self.0, &extract("mix")[..]), v);
    }

    fn encrypt(&mut self, pt: &[u8]) -> Result<Vec<u8>> {
        let ct = seal(&hash(&self.0, &extract("handshake encryption")[..]), pt)?;
        self.mix(&ct);
        Ok(ct)
    }

    fn decrypt(&mut self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let pt = open(&hash(&self.0, &extract("handshake encryption")[..]), ct)?;
        self.mix(ct);
        Ok(pt)
    }

    fn kem(&mut self, pk: &[u8], ss: &[u8], ct: &[u8]) {
        [pk, ss, ct].iter().for_each(|p| self.mix(p));
    }

    /// The exported key, for use as the WireGuard pre-shared key.
    fn export(&self) -> Zeroizing<Vec<u8>> {
        let label = extract("user");
        let label = hash(&hash(&label, b"rosenpass.eu"), b"wireguard psk");
        Zeroizing::new(hash(&self.0, &label[..]).to_vec())
    }

    /// The key of the confirmation from the responder.
    fn confirm(&self) -> Key {
        hash(&self.0, &extract("responder handshake encryption")[..])
    }
}

/// The long-term keys of one side.
struct Side {
    sk: Zeroizing<Vec<u8>>,
    pk: Vec<u8>,
    peer: Vec<u8>,
    psk: Key,
}

impl Side {
    fn parse(b: &[u8]) -> Self {
        let mut psk = Zeroizing::new([0; 32]);
        psk.copy_from_slice(&b[SK + 2 * PK..]);
        Self {
            sk: Zeroizing::new(b[..SK].to_vec()),
            pk: b[SK..SK + PK].to_vec(),
            peer: b[SK + PK..SK + 2 * PK].to_vec(),
            psk,
        }
    }

    fn open(&self, ct: &[u8]) -> Result<SharedSecret> {
        decaps(&*static_kem()?, &self.sk, ct)
    }

    fn seal(&self, rng: &mut dyn EntropySource) -> Result<Sealed> {
        let pk = PublicKey::from_bytes(&self.peer, Len::fixed(PK))?;
        let (ct, ss) = static_kem()?.encaps(&pk, rng)?;
        Ok(Sealed {
            ct: ct.as_bytes().to_vec(),
            ss: Zeroizing::new(ss.as_bytes().to_vec()),
        })
    }
}

fn decaps(kem: &dyn Kem, sk: &[u8], ct: &[u8]) -> Result<SharedSecret> {
    let sk = PrivateKey::from_bytes(sk, Len::fixed(sk.len()))?;
    kem.decaps(&sk, &Ciphertext::from_bytes(ct, Len::fixed(ct.len()))?)
}

fn seal_ephemeral(pk: &[u8], coins: &[u8; 32]) -> Result<Sealed> {
    let (pk, coins) = (
        PublicKey::from_bytes(pk, Len::fixed(EPK))?,
        Seed::from_bytes(coins, Len::fixed(32))?,
    );
    let (ct, ss) = ephemeral_kem()?.encaps_from_coins(&pk, &coins)?;
    Ok(Sealed {
        ct: ct.as_bytes().to_vec(),
        ss: Zeroizing::new(ss.as_bytes().to_vec()),
    })
}

/// What the initiator keeps between its messages.
struct Hello {
    chain: Chain,
    sidi: [u8; 4],
    esk: Zeroizing<Vec<u8>>,
    epk: Vec<u8>,
}

/// InitHello.
fn init_hello(
    me: &Side,
    sidi: [u8; 4],
    esk: &[u8],
    epk: &[u8],
    s: &Sealed,
) -> Result<(Hello, Vec<u8>)> {
    let mut c = Chain::new(&me.peer);
    c.mix(&sidi);
    c.mix(epk);
    c.kem(&me.peer, &s.ss, &s.ct);
    let pidi = c.encrypt(&peer_id(&me.pk)[..])?;
    c.mix(&me.pk);
    c.mix(&context(&me.psk[..], &me.pk, &me.peer)[..]);
    let auth = c.encrypt(b"")?;
    let m = envelope(0x81, &[&sidi, epk, &s.ct, &pidi, &auth], &me.peer);
    Ok((
        Hello {
            chain: c,
            sidi,
            esk: Zeroizing::new(esk.to_vec()),
            epk: epk.to_vec(),
        },
        m,
    ))
}

fn biscuit_ad(own: &[u8], sidi: &[u8], sidr: &[u8]) -> Key {
    let d = hash(&domain(&["biscuit additional data"]), own);
    hash(&hash(&d, sidi), sidr)
}

fn biscuit_aead(k: &Key) -> Result<XChaCha20Poly1305> {
    XChaCha20Poly1305::new_from_slice(&k[..]).map_err(|_| Error::Backend("XChaCha20-Poly1305 key"))
}

/// Number of the only biscuit of a session (1, little endian).
const BISCUIT_NO: [u8; 12] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Reads InitHello and answers with RespHello.
fn resp_hello(
    me: &Side,
    m: &[u8],
    sidr: [u8; 4],
    seal_e: impl FnOnce(&[u8]) -> Result<Sealed>,
    s: &Sealed,
    bk: &Key,
    n: &[u8; 24],
) -> Result<Vec<u8>> {
    let m = payload(0x81, m, 4 + EPK + CT + PIDI + TAG, &me.pk)?;
    let (sidi, m) = m.split_at(4);
    let (epk, m) = m.split_at(EPK);
    let (ct, m) = m.split_at(CT);
    let (pidi, auth) = m.split_at(PIDI);
    let mut c = Chain::new(&me.pk);
    c.mix(sidi);
    c.mix(epk);
    c.kem(&me.pk, me.open(ct)?.as_bytes(), ct);
    let id = peer_id(&me.peer);
    if !nextssl_core::ct_eq(&c.decrypt(pidi)?, &id[..]) {
        return Err(Error::ProtocolAborted(
            "the initiator is not the expected peer",
        ));
    }
    c.mix(&me.peer);
    c.mix(&context(&me.psk[..], &me.peer, &me.pk)[..]);
    c.decrypt(auth)?;
    c.mix(&sidr);
    c.mix(sidi);
    let e = seal_e(epk)?;
    c.kem(epk, &e.ss, &e.ct);
    c.kem(&me.peer, &s.ss, &s.ct);
    let mut b = Zeroizing::new([&id[..], &BISCUIT_NO, &c.0[..]].concat());
    let ad = biscuit_ad(&me.pk, sidi, &sidr);
    biscuit_aead(bk)?
        .encrypt_in_place(&(*n).into(), &ad[..], &mut *b)
        .map_err(|_| Error::Backend("XChaCha20-Poly1305"))?;
    let biscuit = [&n[..], &b].concat();
    c.mix(&biscuit);
    let auth = c.encrypt(b"")?;
    Ok(envelope(
        0x82,
        &[&sidr, sidi, &e.ct, &s.ct, &auth, &biscuit],
        &me.peer,
    ))
}

/// Reads RespHello and answers with InitConf.
fn init_conf(me: &Side, h: Hello, m: &[u8]) -> Result<(Chain, Vec<u8>)> {
    let m = payload(0x82, m, 8 + ECT + CT + TAG + BISCUIT, &me.pk)?;
    let (sid, m) = m.split_at(8);
    let (sidr, sidi) = sid.split_at(4);
    let (ecti, m) = m.split_at(ECT);
    let (scti, m) = m.split_at(CT);
    let (auth, biscuit) = m.split_at(TAG);
    if sidi != h.sidi {
        return Err(Error::ProtocolAborted("unknown session"));
    }
    let mut c = h.chain;
    c.mix(sidr);
    c.mix(sidi);
    c.kem(
        &h.epk,
        decaps(&*ephemeral_kem()?, &h.esk, ecti)?.as_bytes(),
        ecti,
    );
    c.kem(&me.pk, me.open(scti)?.as_bytes(), scti);
    c.mix(biscuit);
    c.decrypt(auth)?;
    c.mix(sidi);
    c.mix(sidr);
    let auth = c.encrypt(b"")?;
    Ok((c, envelope(0x83, &[sidi, sidr, biscuit, &auth], &me.peer)))
}

/// Reads InitConf and answers with the confirmation. The state comes from the biscuit alone.
fn resp_conf(me: &Side, m: &[u8], bk: &Key) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let m = payload(0x83, m, 8 + BISCUIT + TAG, &me.pk)?;
    let (sid, m) = m.split_at(8);
    let (sidi, sidr) = sid.split_at(4);
    let (biscuit, auth) = m.split_at(BISCUIT);
    let mut n = [0; 24];
    n.copy_from_slice(&biscuit[..24]);
    let mut b = Zeroizing::new(biscuit[24..].to_vec());
    let ad = biscuit_ad(&me.pk, sidi, sidr);
    biscuit_aead(bk)?
        .decrypt_in_place(&n.into(), &ad[..], &mut *b)
        .map_err(|_| Error::AuthenticationFailed)?;
    if !nextssl_core::ct_eq(&b[..32], &peer_id(&me.peer)[..]) || b[32..44] != BISCUIT_NO {
        return Err(Error::ProtocolAborted(
            "the biscuit belongs to another session",
        ));
    }
    let mut ck = Zeroizing::new([0; 32]);
    ck.copy_from_slice(&b[44..]);
    let mut c = Chain(ck);
    c.mix(biscuit);
    c.encrypt(b"")?;
    c.mix(sidi);
    c.mix(sidr);
    c.decrypt(auth)?;
    let tag = seal(&c.confirm(), b"")?;
    Ok((c.export(), envelope(0x84, &[sidi, &[0; 8], &tag], &me.peer)))
}

/// Reads the confirmation.
fn finish(me: &Side, c: &Chain, sidi: [u8; 4], m: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let m = payload(0x84, m, 4 + 8 + TAG, &me.pk)?;
    if m[..4] != sidi || m[4..12] != [0; 8] {
        return Err(Error::ProtocolAborted("unknown session"));
    }
    open(&c.confirm(), &m[12..])?;
    Ok(c.export())
}

fn initiator(b: &[u8], rng: &mut dyn EntropySource) -> Result<Started> {
    let me = Side::parse(b);
    let mut sidi = [0; 4];
    rng.fill(&mut sidi)?;
    let (epk, esk) = ephemeral_kem()?.keygen(rng)?;
    let s = me.seal(rng)?;
    let (h, m) = init_hello(&me, sidi, esk.as_bytes(), epk.as_bytes(), &s)?;
    let state = wait(move |m| {
        let (c, conf) = init_conf(&me, h, m)?;
        let last = wait(move |m| Ok(ThresholdStep::Done(finish(&me, &c, sidi, m)?, None)));
        Ok(ThresholdStep::Send(last, conf))
    });
    Ok((state, m))
}

fn responder(b: &[u8], rng: &mut dyn EntropySource) -> Result<Started> {
    let me = Side::parse(b);
    let (mut sidr, mut n) = ([0; 4], [0; 24]);
    let (mut coins, mut bk) = (Zeroizing::new([0; 32]), Zeroizing::new([0; 32]));
    rng.fill(&mut sidr)?;
    rng.fill(&mut n)?;
    n[0] &= 0x7f; // the number of the biscuit key, always the first
    rng.fill(&mut coins[..])?;
    rng.fill(&mut bk[..])?;
    let s = me.seal(rng)?;
    let state = wait(move |m| {
        let answer = resp_hello(&me, m, sidr, |pk| seal_ephemeral(pk, &coins), &s, &bk, &n)?;
        let last = wait(move |m| {
            let (key, conf) = resp_conf(&me, m, &bk)?;
            Ok(ThresholdStep::Done(key, Some(conf)))
        });
        Ok(ThresholdStep::Send(last, answer))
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

    const ONE: usize = SK + PK;

    /// Private and public key of A, then of B, of the upstream test vector.
    const KEYS: &[u8; 2 * ONE] = include_bytes!("kat/keys.bin");

    fn inputs(psk: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (a, b) = KEYS.split_at(ONE);
        ([a, &b[SK..], psk].concat(), [b, &a[SK..], psk].concat())
    }

    /// The message without the cookie: the upstream fills it from a stored cookie value.
    fn cut(m: &[u8]) -> &[u8] {
        &m[..m.len() - 16]
    }

    #[test]
    fn upstream_vector() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = |n: &str| unhex(&j["vectors"][0][format!("{n}_hex")]);
        let (a, b) = inputs(&v("psk"));
        let (a, b) = (Side::parse(&a), Side::parse(&b));
        let sealed = |n: &str| Sealed {
            ct: v(&format!("ct_{n}")),
            ss: Zeroizing::new(v(&format!("ss_{n}"))),
        };
        let sidi = v("sidi").try_into().unwrap();
        let (h, m1) = init_hello(&a, sidi, &v("eski"), &v("epki"), &sealed("a")).unwrap();
        assert_eq!(h.chain.0[..], v("ihr8"));
        assert_eq!(cut(&m1), cut(&v("m1")));
        let bk = Zeroizing::new(v("biscuit_key").try_into().unwrap());
        let n = v("biscuit_nonce").try_into().unwrap();
        let sidr = v("sidr").try_into().unwrap();
        let m2 = resp_hello(&b, &m1, sidr, |_| Ok(sealed("e")), &sealed("b"), &bk, &n).unwrap();
        assert_eq!(cut(&m2), cut(&v("m2")));
        let (c, m3) = init_conf(&a, h, &m2).unwrap();
        assert_eq!(cut(&m3), cut(&v("m3")));
        let (kb, m4) = resp_conf(&b, &m3, &bk).unwrap();
        assert_eq!(cut(&m4), cut(&v("m4")));
        assert_eq!(kb[..], v("osk"));
        assert_eq!(finish(&a, &c, sidi, &m4).unwrap()[..], v("osk"));
    }

    #[test]
    fn handshake() {
        let (a, b) = inputs(&[7; 32]);
        let go = |a: &[u8], b: &[u8], s| run(a, b, &mut Stream(1), &mut Stream(2), s);
        let (k, all) = go(&a, &b, None).unwrap();
        assert_eq!(k[0], k[1]);
        assert_eq!(all.len(), 4);
        for turn in 0..4 {
            // every byte except the cookie is authenticated
            assert!(go(&a, &b, Some((turn, 8 * 5 + 1))).is_err());
        }
        let mut other = b.clone();
        *other.last_mut().unwrap() ^= 1;
        assert!(go(&a, &other, None).is_err());
        assert!(go(&a[1..], &b, None).is_err());
    }
}
