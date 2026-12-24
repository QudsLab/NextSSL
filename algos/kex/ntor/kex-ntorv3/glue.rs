//! ntor v3 handshake of Tor (ntor3-curve25519-sha3_256-1). The scheme steps follow tor 0.4.8.17,
//! src/core/crypto/onion_ntor_v3.c; the big-number or group arithmetic is the crate named in algo.toml. Keys: static
//! key followed by the ephemeral key; the static key of the relay (server) is its onion key B, the client has none (its
//! first half is not used). `relay_id` is the Ed25519 identity of the relay, `verification` the circuit verification
//! string. The registry interface gives 64 bytes of key material; `request`, `reply` and `accept` are the messages with
//! their encrypted contents.

use aes::cipher::{KeyIvInit, StreamCipher};
use aes::Aes256;
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};
use sha3::{Digest, Sha3_256};
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

const SK: usize = 64;
const PK: usize = 64;
const SS: usize = 64;
type Secret = [u8; 32];
type Public = [u8; 32];
type Shared = Zeroizing<Secret>;

/// X25519; a low-order point is an error.
fn dh(sk: &[u8; 32], pk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let s = StaticSecret::from(*sk).diffie_hellman(&XPublic::from(*pk));
    if !s.was_contributory() {
        return Err(Error::InvalidInput("low-order point"));
    }
    Ok(Zeroizing::new(s.to_bytes()))
}

fn public(sk: &[u8; 32]) -> Result<[u8; 32]> {
    Ok(XPublic::from(&StaticSecret::from(*sk)).to_bytes())
}

/// The private keys of one side: static, ephemeral.
type Secrets = Zeroizing<[Secret; 2]>;
type Publics = [Public; 2];

fn secrets(b: &[u8]) -> Result<Secrets> {
    Len::fixed(SK).check("sk", b.len())?;
    Ok(Zeroizing::new(std::array::from_fn(|i| {
        std::array::from_fn(|j| b[i * 32 + j])
    })))
}

fn publics(b: &[u8]) -> Result<Publics> {
    Len::fixed(PK).check("pk", b.len())?;
    Ok(std::array::from_fn(|i| {
        std::array::from_fn(|j| b[i * 32 + j])
    }))
}

const ID: &[u8] = b"ntor3-curve25519-sha3_256-1";

/// A byte string with its 64-bit big-endian length in front.
fn encap(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u64).to_be_bytes()[..], b].concat()
}

fn tweak(t: &[u8]) -> Vec<u8> {
    encap(&[ID, b":", t].concat())
}

fn hash(t: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, tweak(t));
    parts.iter().for_each(|p| Digest::update(&mut h, p));
    Zeroizing::new(h.finalize().into())
}

/// SHAKE-256 with a tweak: an AES-256 key, then `n` bytes.
fn xof(t: &[u8], parts: &[&[u8]], n: usize) -> (Zeroizing<[u8; 32]>, Zeroizing<Vec<u8>>) {
    let mut h = Shake256::default();
    h.update(&tweak(t));
    parts.iter().for_each(|p| h.update(p));
    let mut r = h.finalize_xof();
    let (mut key, mut out) = (Zeroizing::new([0; 32]), Zeroizing::new(vec![0; n]));
    r.read(&mut key[..]);
    r.read(&mut out);
    (key, out)
}

/// AES-256-CTR with a zero counter block.
fn crypt(key: &[u8; 32], d: &[u8]) -> Vec<u8> {
    let mut d = d.to_vec();
    ctr::Ctr128BE::<Aes256>::new(&(*key).into(), &[0; 16].into()).apply_keystream(&mut d);
    d
}

/// Relay identity (Ed25519), relay key B, client key X and the verification string.
struct Head<'a> {
    id: &'a [u8],
    b: Public,
    x: Public,
    ver: &'a [u8],
}

impl Head<'_> {
    /// Encryption and MAC of the first message; `open` when `msg` is the encrypted one.
    fn first(&self, bx: &Shared, msg: &[u8], open: bool) -> (Vec<u8>, Zeroizing<Secret>) {
        let (key, mac) = xof(
            b"kdf_phase1",
            &[&bx[..], self.id, &self.x, &self.b, ID, &encap(self.ver)],
            32,
        );
        let out = crypt(&key, msg);
        let c = if open { msg } else { &out };
        let tag = hash(b"msg_mac", &[&encap(&mac), self.id, &self.b, &self.x, c]);
        (out, tag)
    }

    /// The key seed and the verify value.
    fn seeds(&self, xy: &Shared, bx: &Shared, y: &Public) -> [Zeroizing<Secret>; 2] {
        let ver = encap(self.ver);
        let parts: [&[u8]; 8] = [&xy[..], &bx[..], self.id, &self.b, &self.x, y, ID, &ver];
        [hash(b"key_seed", &parts), hash(b"verify", &parts)]
    }

    fn auth(&self, verify: &Secret, y: &Public, tag: &[u8], c: &[u8]) -> Zeroizing<Secret> {
        hash(
            b"auth_final",
            &[
                verify,
                self.id,
                &self.b,
                y,
                &self.x,
                tag,
                &encap(c),
                ID,
                b"Server",
            ],
        )
    }
}

/// The client between its two messages.
pub struct Client {
    id: [u8; 32],
    b: Public,
    x: Zeroizing<Secret>,
    tag: Zeroizing<Secret>,
}

/// Starts a handshake with the relay (`id`, `b`); `x` is a fresh key. Returns the state and the onion skin.
pub fn request(
    id: &[u8; 32],
    b: &[u8; 32],
    x: &[u8; 32],
    verification: &[u8],
    msg: &[u8],
) -> Result<(Client, Vec<u8>)> {
    let head = Head {
        id,
        b: *b,
        x: public(x)?,
        ver: verification,
    };
    let bx = dh(x, b)?;
    let (c, tag) = head.first(&bx, msg, false);
    let out = [&id[..], b, &head.x, &c, &tag[..]].concat();
    Ok((
        Client {
            id: *id,
            b: *b,
            x: Zeroizing::new(*x),
            tag,
        },
        out,
    ))
}

/// The answer of the relay.
pub struct Answer {
    /// The message of the client.
    pub message: Vec<u8>,
    /// Key material.
    pub keys: Zeroizing<Vec<u8>>,
    /// The bytes for the client.
    pub reply: Vec<u8>,
}

/// The relay: opens the onion skin and answers with `msg` and `n` bytes of key material. `y` is a fresh key.
pub fn reply(
    id: &[u8; 32],
    sk: [&[u8; 32]; 2],
    verification: &[u8],
    skin: &[u8],
    msg: &[u8],
    n: usize,
) -> Result<Answer> {
    nextssl_core::check_len("message", skin.len(), 128, 1 << 16)?;
    let [b, y] = sk;
    let head = Head {
        id,
        b: public(b)?,
        x: std::array::from_fn(|i| skin[64 + i]),
        ver: verification,
    };
    if skin[..32] != id[..] || skin[32..64] != head.b {
        return Err(Error::InvalidInput("the message is for another relay"));
    }
    let (c, tag) = skin[96..].split_at(skin.len() - 128);
    let bx = dh(b, &head.x)?;
    let (message, want) = head.first(&bx, c, true);
    if !nextssl_core::ct_eq(&want[..], tag) {
        return Err(Error::AuthenticationFailed);
    }
    let y_pub = public(y)?;
    let [seed, verify] = head.seeds(&dh(y, &head.x)?, &bx, &y_pub);
    let (key, keys) = xof(b"kdf_final", &[&seed[..]], n);
    let c = crypt(&key, msg);
    let auth = head.auth(&verify, &y_pub, tag, &c);
    Ok(Answer {
        message,
        keys,
        reply: [&y_pub[..], &auth[..], &c].concat(),
    })
}

/// The message of the relay and the key material.
type Opened = (Vec<u8>, Zeroizing<Vec<u8>>);

impl Client {
    /// Checks the answer of the relay: its message and `n` bytes of key material.
    pub fn accept(&self, verification: &[u8], reply: &[u8], n: usize) -> Result<Opened> {
        nextssl_core::check_len("message", reply.len(), 64, 1 << 16)?;
        let y: Public = std::array::from_fn(|i| reply[i]);
        let (auth, c) = reply[32..].split_at(32);
        let head = Head {
            id: &self.id,
            b: self.b,
            x: public(&self.x)?,
            ver: verification,
        };
        let [seed, verify] = head.seeds(&dh(&self.x, &y)?, &dh(&self.x, &self.b)?, &y);
        if !nextssl_core::ct_eq(&head.auth(&verify, &y, &self.tag[..], c)[..], auth) {
            return Err(Error::AuthenticationFailed);
        }
        let (key, keys) = xof(b"kdf_final", &[&seed[..]], n);
        Ok((crypt(&key, c), keys))
    }
}

impl Alg {
    /// The key material of a run; it does not depend on the messages.
    fn exchange(&self, sk: &Secrets, pk: &Publics) -> Result<Zeroizing<Vec<u8>>> {
        let own = [public(&sk[0])?, public(&sk[1])?];
        let (b, x, y) = if self.first {
            (pk[0], own[1], pk[1])
        } else {
            (own[0], pk[1], own[1])
        };
        let bx = if self.first {
            dh(&sk[1], &pk[0])?
        } else {
            dh(&sk[0], &pk[1])?
        };
        let head = Head {
            id: &self.relay_id,
            b,
            x,
            ver: &self.verification,
        };
        let [seed, _] = head.seeds(&dh(&sk[1], &pk[1])?, &bx, &y);
        Ok(xof(b"kdf_final", &[&seed[..]], SS).1)
    }
}

struct Alg {
    first: bool,
    relay_id: Vec<u8>,
    verification: Vec<u8>,
}

impl Kex for Alg {
    fn sizes(&self) -> Sizes {
        let l = Some(Len::fixed(SK));
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: l,
            seed: l,
            ss: Some(Len::fixed(SS)),
            ..Sizes::NONE
        }
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SK).check("seed", seed.len())?;
        let mut pk = Vec::with_capacity(PK);
        for s in secrets(seed.as_bytes())?.iter() {
            pk.extend_from_slice(&public(s)?);
        }
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(seed.as_bytes(), Len::fixed(SK))?,
        ))
    }

    fn agree(&self, sk: &PrivateKey, peer: &PublicKey) -> Result<SharedSecret> {
        let out = self.exchange(&secrets(sk.as_bytes())?, &publics(peer.as_bytes())?)?;
        SharedSecret::from_bytes(&out, Len::fixed(SS))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Kex>> {
    let first = match params.opt_str("role")?.unwrap_or("client") {
        "client" => true,
        "server" => false,
        _ => return Err(Error::InvalidInput("role must be client or server")),
    };
    let relay_id = params
        .opt_bytes("relay_id")?
        .ok_or(Error::InvalidInput("the parameter relay_id is missing"))?
        .to_vec();
    nextssl_core::check_len("relay_id", relay_id.len(), 32, 32)?;
    let verification = params
        .opt_bytes("verification")?
        .unwrap_or_default()
        .to_vec();
    nextssl_core::check_len("verification", verification.len(), 0, 65535)?;
    Ok(Box::new(Alg {
        first,
        relay_id,
        verification,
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

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[format!("{n}_hex")]);
            let k = |n: &str| -> [u8; 32] { h(n).try_into().unwrap() };
            let (id, b, x, y, ver) = (k("relay_id"), k("b"), k("x"), k("y"), h("verification"));
            let (state, skin) =
                request(&id, &public(&b).unwrap(), &x, &ver, &h("client_msg")).unwrap();
            assert_eq!(skin, h("request"));
            let a = reply(&id, [&b, &y], &ver, &skin, &h("server_msg"), 256).unwrap();
            assert_eq!((&a.message, &a.reply), (&h("client_msg"), &h("reply")));
            assert_eq!(a.keys[..], h("keys"));
            let (m, keys) = state.accept(&ver, &a.reply, 256).unwrap();
            assert_eq!((m, keys), (h("server_msg"), a.keys));
            let mut bad = a.reply.clone();
            bad[70] ^= 1;
            assert_eq!(
                state.accept(&ver, &bad, 9).unwrap_err(),
                Error::AuthenticationFailed
            );
            assert!(reply(&id, [&b, &y], b"other", &skin, b"", 9).is_err());
            // the registry interface gives the same key material
            let alg = |first| Alg {
                first,
                relay_id: id.to_vec(),
                verification: ver.clone(),
            };
            let p = |a: &[u8; 32], b: &[u8; 32]| [public(a).unwrap(), public(b).unwrap()];
            let c = alg(true)
                .exchange(&Zeroizing::new([[7; 32], x]), &p(&b, &y))
                .unwrap();
            let s = alg(false)
                .exchange(&Zeroizing::new([b, y]), &p(&[7; 32], &x))
                .unwrap();
            assert_eq!((&c[..], &s[..]), (&h("keys")[..SS], &h("keys")[..SS]));
        }
    }
}
