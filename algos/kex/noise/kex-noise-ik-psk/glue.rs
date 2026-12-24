//! Noise protocol Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s. The scheme steps follow the Noise specification, revision 34;
//! the big-number or group arithmetic is the crate named in algo.toml. Keys: the static key followed by the ephemeral
//! key. The registry interface computes the whole handshake with empty payloads from both public keys and gives the two
//! transport keys, initiator first; the type `Handshake` exchanges the real messages. A new ephemeral key is needed for
//! every exchange.

use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Mac as _, SimpleHmac};
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroize,
    Zeroizing,
};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

const NAME: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// Tokens of the pre-messages (initiator, responder) and of the handshake messages.
const PRE: [&str; 2] = ["", "s"];
const PATTERN: &[&str] = &["e,es,s,ss", "e,ee,se,psk"];
const SK: usize = 64;
const SS: usize = 64;

/// The symmetric state of the Noise specification, section 5.2.
#[derive(Clone)]
struct Symmetric {
    h: [u8; 32],
    ck: Zeroizing<[u8; 32]>,
    k: Option<Zeroizing<[u8; 32]>>,
    n: u64,
}

fn blake(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    parts.iter().for_each(|p| Digest::update(&mut h, p));
    h.finalize().into()
}

/// HKDF of section 4.3: `N` outputs of 32 bytes.
fn kdf<const N: usize>(ck: &[u8], ikm: &[u8]) -> Result<[Zeroizing<[u8; 32]>; N]> {
    let mac = |k: &[u8], a: &[u8], b: &[u8]| -> Result<Zeroizing<[u8; 32]>> {
        let m = <SimpleHmac<Blake2s256> as KeyInit>::new_from_slice(k);
        let m = m
            .map_err(|_| Error::Backend("hmac"))?
            .chain_update(a)
            .chain_update(b);
        Ok(Zeroizing::new(m.finalize().into_bytes().into()))
    };
    let prk = mac(ck, ikm, b"")?;
    let mut out = std::array::from_fn(|_| Zeroizing::new([0; 32]));
    let mut last: Vec<u8> = Vec::new();
    for (i, o) in out.iter_mut().enumerate() {
        *o = mac(&prk[..], &last, &[i as u8 + 1])?;
        last.zeroize();
        last = o.to_vec();
    }
    last.zeroize();
    Ok(out)
}

/// ChaChaPoly of section 12.3.
fn aead(k: &[u8; 32], n: u64) -> (ChaCha20Poly1305, Nonce) {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    (ChaCha20Poly1305::new(&(*k).into()), nonce.into())
}

impl Symmetric {
    fn new(prologue: &[u8]) -> Self {
        let mut h = [0; 32];
        if NAME.len() <= 32 {
            h[..NAME.len()].copy_from_slice(NAME);
        } else {
            h = blake(&[NAME]);
        }
        let mut s = Self {
            h,
            ck: Zeroizing::new(h),
            k: None,
            n: 0,
        };
        s.mix_hash(prologue);
        s
    }

    fn mix_hash(&mut self, d: &[u8]) {
        self.h = blake(&[&self.h, d]);
    }

    fn mix_key(&mut self, ikm: &[u8]) -> Result<()> {
        let [ck, k] = kdf(&self.ck[..], ikm)?;
        (self.ck, self.k, self.n) = (ck, Some(k), 0);
        Ok(())
    }

    fn mix_key_and_hash(&mut self, ikm: &[u8]) -> Result<()> {
        let [ck, h, k] = kdf(&self.ck[..], ikm)?;
        self.mix_hash(&h[..]);
        (self.ck, self.k, self.n) = (ck, Some(k), 0);
        Ok(())
    }

    fn seal(&mut self, d: &[u8]) -> Result<Vec<u8>> {
        let mut c = d.to_vec();
        if let Some(k) = &self.k {
            let (a, n) = aead(k, self.n);
            c = a
                .encrypt(
                    &n,
                    Payload {
                        msg: d,
                        aad: &self.h,
                    },
                )
                .map_err(|_| Error::Backend("aead"))?;
            self.n += 1;
        }
        self.mix_hash(&c);
        Ok(c)
    }

    fn open(&mut self, c: &[u8]) -> Result<Vec<u8>> {
        let mut d = c.to_vec();
        if let Some(k) = &self.k {
            let (a, n) = aead(k, self.n);
            d = a
                .decrypt(
                    &n,
                    Payload {
                        msg: c,
                        aad: &self.h,
                    },
                )
                .map_err(|_| Error::AuthenticationFailed)?;
            self.n += 1;
        }
        self.mix_hash(c);
        Ok(d)
    }

    fn overhead(&self) -> usize {
        self.k.as_ref().map_or(0, |_| 16)
    }
}

fn dh(sk: &StaticSecret, pk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let s = sk.diffie_hellman(&XPublic::from(*pk));
    if !s.was_contributory() {
        return Err(Error::InvalidInput("low-order point"));
    }
    Ok(Zeroizing::new(s.to_bytes()))
}

fn public(sk: &StaticSecret) -> [u8; 32] {
    XPublic::from(sk).to_bytes()
}

/// The result of a handshake: the key of the initiator's messages, the key of the responder's messages, and the
/// handshake hash (channel binding).
pub struct Finished {
    /// Key for messages from the initiator to the responder.
    pub initiator: Zeroizing<[u8; 32]>,
    /// Key for messages from the responder to the initiator.
    pub responder: Zeroizing<[u8; 32]>,
    /// Handshake hash.
    pub hash: [u8; 32],
}

/// One side of a handshake with messages.
pub struct Handshake {
    first: bool,
    at: usize,
    sym: Symmetric,
    s: StaticSecret,
    e: StaticSecret,
    rs: Option<[u8; 32]>,
    re: Option<[u8; 32]>,
    psk: Zeroizing<[u8; 32]>,
}

impl Handshake {
    /// `sk` is the static and the ephemeral private key (only the ephemeral one when the pattern has no static
    /// keys); the ephemeral key must be fresh. `peer` is the static public key of the other side where the
    /// pattern needs it in advance.
    pub fn new(
        first: bool,
        sk: &[u8],
        peer: Option<&[u8; 32]>,
        prologue: &[u8],
        psk: &[u8; 32],
    ) -> Result<Self> {
        Len::fixed(SK).check("sk", sk.len())?;
        let part = |b: &[u8]| StaticSecret::from(std::array::from_fn(|i| b[i]));
        let (s, e) = (part(sk), part(&sk[SK - 32..]));
        let mut sym = Symmetric::new(prologue);
        for (pre, own) in PRE.iter().zip([first, !first]) {
            if *pre == "s" {
                let mine = public(&s);
                let key = if own { Some(&mine) } else { peer };
                sym.mix_hash(key.ok_or(Error::InvalidInput(
                    "the pattern needs the static key of the peer",
                ))?);
            }
        }
        Ok(Self {
            first,
            at: 0,
            sym,
            s,
            e,
            rs: peer.copied(),
            re: None,
            psk: Zeroizing::new(*psk),
        })
    }

    fn token(&mut self, t: &str) -> Result<()> {
        let missing = Error::ProtocolAborted("a key of the peer is missing");
        if t == "psk" {
            return self.sym.mix_key_and_hash(&self.psk[..]);
        }
        // the first letter is the key of the initiator, the second the key of the responder
        let (mine, theirs) = if self.first {
            (&t[..1], &t[1..])
        } else {
            (&t[1..], &t[..1])
        };
        let sk = if mine == "s" { &self.s } else { &self.e };
        let pk = if theirs == "s" { self.rs } else { self.re };
        let v = dh(sk, &pk.ok_or(missing)?)?;
        self.sym.mix_key(&v[..])
    }

    /// The next message of this side, carrying `payload`.
    pub fn write(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if self.at >= PATTERN.len() || (self.at % 2 == 0) != self.first {
            return Err(Error::ProtocolAborted("it is not the turn of this side"));
        }
        let mut out = Vec::new();
        for t in PATTERN[self.at].split(',') {
            match t {
                "e" => {
                    let e = public(&self.e);
                    self.sym.mix_hash(&e);
                    self.sym.mix_key(&e)?;
                    out.extend_from_slice(&e);
                }
                "s" => out.extend(self.sym.seal(&public(&self.s))?),
                t => self.token(t)?,
            }
        }
        out.extend(self.sym.seal(payload)?);
        self.at += 1;
        Ok(out)
    }

    /// Reads a message of the other side and returns its payload.
    pub fn read(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        if self.at >= PATTERN.len() || (self.at % 2 == 0) == self.first {
            return Err(Error::ProtocolAborted("it is the turn of this side"));
        }
        let mut rest = msg;
        let mut take = |n: usize| -> Result<Vec<u8>> {
            nextssl_core::check_len("message", rest.len(), n, usize::MAX)?;
            let (a, b) = rest.split_at(n);
            rest = b;
            Ok(a.to_vec())
        };
        for t in PATTERN[self.at].split(',') {
            match t {
                "e" => {
                    let e = take(32)?;
                    self.sym.mix_hash(&e);
                    self.sym.mix_key(&e)?;
                    self.re = Some(std::array::from_fn(|i| e[i]));
                }
                "s" => {
                    let c = take(32 + self.sym.overhead())?;
                    let s = self.sym.open(&c)?;
                    self.rs = Some(std::array::from_fn(|i| s[i]));
                }
                t => self.token(t)?,
            }
        }
        let payload = self.sym.open(rest)?;
        self.at += 1;
        Ok(payload)
    }

    /// The static public key of the other side, once known.
    pub fn peer(&self) -> Option<[u8; 32]> {
        self.rs
    }

    /// The keys after the last message.
    pub fn finish(&self) -> Result<Finished> {
        if self.at < PATTERN.len() {
            return Err(Error::ProtocolAborted("the handshake is not finished"));
        }
        let [initiator, responder] = kdf(&self.sym.ck[..], b"")?;
        Ok(Finished {
            initiator,
            responder,
            hash: self.sym.h,
        })
    }
}

struct Alg {
    first: bool,
    prologue: Vec<u8>,
    psk: Zeroizing<[u8; 32]>,
}

impl Kex for Alg {
    fn sizes(&self) -> Sizes {
        let l = Some(Len::fixed(SK));
        Sizes {
            pk: l,
            sk: l,
            seed: l,
            ss: Some(Len::fixed(SS)),
            ..Sizes::NONE
        }
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SK).check("seed", seed.len())?;
        let part = |b: &[u8]| public(&StaticSecret::from(std::array::from_fn(|i| b[i])));
        let pk: Vec<u8> = seed.as_bytes().chunks_exact(32).flat_map(part).collect();
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(SK))?,
            PrivateKey::from_bytes(seed.as_bytes(), Len::fixed(SK))?,
        ))
    }

    /// The whole handshake with empty payloads, computed from both public keys.
    fn agree(&self, sk: &PrivateKey, peer: &PublicKey) -> Result<SharedSecret> {
        Len::fixed(SK).check("pk", peer.len())?;
        let (_, p) = peer.as_bytes().split_at(SK - 32);
        let rs: [u8; 32] = std::array::from_fn(|i| peer.as_bytes()[i]);
        let mut a = Handshake::new(
            self.first,
            sk.as_bytes(),
            Some(&rs),
            &self.prologue,
            &self.psk,
        )?;
        a.re = Some(std::array::from_fn(|i| p[i]));
        for (i, m) in PATTERN.iter().enumerate() {
            let own = (i % 2 == 0) == self.first;
            for t in m.split(',') {
                match t {
                    "e" => {
                        let e = if own {
                            public(&a.e)
                        } else {
                            std::array::from_fn(|i| p[i])
                        };
                        a.sym.mix_hash(&e);
                        a.sym.mix_key(&e)?;
                    }
                    "s" => drop(a.sym.seal(&if own { public(&a.s) } else { rs })?),
                    t => a.token(t)?,
                }
            }
            a.sym.seal(b"")?;
        }
        a.at = PATTERN.len();
        let f = a.finish()?;
        let ss = Zeroizing::new([&f.initiator[..], &f.responder[..]].concat());
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Kex>> {
    let first = match params.opt_str("role")?.unwrap_or("client") {
        "client" => true,
        "server" => false,
        _ => return Err(Error::InvalidInput("role must be client or server")),
    };
    let prologue = params.opt_bytes("prologue")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("prologue", prologue.len(), 0, 65535)?;
    let key = params
        .opt_bytes("psk")?
        .ok_or(Error::InvalidInput("the parameter psk is missing"))?;
    Len::fixed(32).check("psk", key.len())?;
    let psk = Zeroizing::new(std::array::from_fn(|i| key[i]));
    Ok(Box::new(Alg {
        first,
        prologue,
        psk,
    }))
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

    /// Published vectors: handshake with payloads, then transport messages with both keys.
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| v.get(n).map(unhex).unwrap_or_default();
            let k = |n: &str| <[u8; 32]>::try_from(h(n)).ok();
            let sk = |r: &str| {
                [
                    h(&format!("{r}_static_hex")),
                    h(&format!("{r}_ephemeral_hex")),
                ]
                .concat()
            };
            let side = |first: bool, r: &str| {
                let peer = k(&format!("{r}_remote_static_hex"));
                Handshake::new(
                    first,
                    &sk(r),
                    peer.as_ref(),
                    &h("prologue_hex"),
                    &k("psk_hex").unwrap(),
                )
                .unwrap()
            };
            let (mut a, mut b) = (side(true, "init"), side(false, "resp"));
            let m = v["messages"].as_array().unwrap();
            for (i, m) in m.iter().take(PATTERN.len()).enumerate() {
                let (x, y) = if i % 2 == 0 {
                    (&mut a, &mut b)
                } else {
                    (&mut b, &mut a)
                };
                let c = x.write(&unhex(&m["payload_hex"])).unwrap();
                assert_eq!(c, unhex(&m["ciphertext_hex"]), "{} message {i}", v["id"]);
                assert_eq!(y.read(&c).unwrap(), unhex(&m["payload_hex"]));
            }
            let (fa, fb) = (a.finish().unwrap(), b.finish().unwrap());
            assert_eq!(
                (fa.hash, &fa.initiator, &fa.responder),
                (fb.hash, &fb.initiator, &fb.responder)
            );
            if let Some(x) = k("handshake_hash_hex") {
                assert_eq!(fa.hash, x);
            }
            for (i, m) in m.iter().enumerate().skip(PATTERN.len()) {
                // messages alternate; a one-sided count of the messages of each key gives the nonce
                let key = if i % 2 == 0 {
                    &fa.initiator
                } else {
                    &fa.responder
                };
                let (c, n) = aead(key, ((i - PATTERN.len()) / 2) as u64);
                assert_eq!(
                    c.encrypt(&n, &unhex(&m["payload_hex"])[..]).unwrap(),
                    unhex(&m["ciphertext_hex"])
                );
            }
        }
    }

    #[test]
    fn whole_and_messages_agree() {
        let alg = |first| Alg {
            first,
            prologue: b"p".to_vec(),
            psk: Zeroizing::new([5; 32]),
        };
        let (a, b) = (alg(true), alg(false));
        let seed = |x: u8| {
            Seed::from_bytes(
                &std::array::from_fn::<u8, SK, _>(|i| i as u8 ^ x),
                Len::fixed(SK),
            )
            .unwrap()
        };
        let ((pa, sa), (pb, sb)) = (
            a.keypair_from_seed(&seed(7)).unwrap(),
            b.keypair_from_seed(&seed(99)).unwrap(),
        );
        let ss = a.agree(&sa, &pb).unwrap();
        assert_eq!(ss, b.agree(&sb, &pa).unwrap());
        let st = |p: &PublicKey| -> [u8; 32] { std::array::from_fn(|i| p.as_bytes()[i]) };
        let mut x = Handshake::new(true, sa.as_bytes(), Some(&st(&pb)), b"p", &[5; 32]).unwrap();
        let mut y = Handshake::new(false, sb.as_bytes(), Some(&st(&pa)), b"p", &[5; 32]).unwrap();
        assert!(y.write(b"").is_err() && x.finish().is_err());
        for i in 0..PATTERN.len() {
            let (p, q) = if i % 2 == 0 {
                (&mut x, &mut y)
            } else {
                (&mut y, &mut x)
            };
            let c = p.write(b"").unwrap();
            q.read(&c).unwrap();
        }
        let f = x.finish().unwrap();
        assert_eq!([&f.initiator[..], &f.responder[..]].concat(), ss.as_bytes());
        // a changed last message, another prologue and a low-order key are refused
        let mut y = Handshake::new(false, sb.as_bytes(), Some(&st(&pa)), b"q", &[5; 32]).unwrap();
        let mut x = Handshake::new(true, sa.as_bytes(), Some(&st(&pb)), b"p", &[5; 32]).unwrap();
        let ok = x
            .write(b"")
            .and_then(|c| y.read(&c))
            .and_then(|_| y.write(b""))
            .and_then(|c| x.read(&c));
        assert!(ok.is_err());
        assert!(a
            .agree(
                &sa,
                &PublicKey::from_bytes(&[0; SK], Len::fixed(SK)).unwrap()
            )
            .is_err());
    }
}
