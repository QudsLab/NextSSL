//! Double Ratchet (X25519, HKDF-SHA256, HMAC-SHA256, AES-256-CBC with HMAC). The scheme steps follow the specification,
//! revision 4, with the functions recommended in section 7.2; the big-number or group arithmetic is the crate named in
//! algo.toml. The registry interface gives the first step (next root key and first chain key) for the shared key `root`
//! of a previous agreement such as X3DH; the type `Ratchet` encrypts and decrypts the messages, also out of order.

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::Aes256;
use cbc::cipher::block_padding::Pkcs7;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac as _};
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};
use sha2::Sha256;
use std::collections::BTreeMap;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

const SK: usize = 32;
const PK: usize = 32;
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

/// The private keys of one side: ratchet key.
type Secrets = Zeroizing<[Secret; 1]>;
type Publics = [Public; 1];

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

/// Skipped message keys kept at most.
const MAX_SKIP: u32 = 1000;
const HEAD: usize = 40;
type Key = Zeroizing<[u8; 32]>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<Key> {
    let m = <Hmac<Sha256> as KeyInit>::new_from_slice(key);
    let mut m = m.map_err(|_| Error::Backend("hmac"))?;
    parts.iter().for_each(|p| m.update(p));
    Ok(Zeroizing::new(m.finalize().into_bytes().into()))
}

fn hkdf<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0; N]);
    let h = Hkdf::<Sha256>::new(Some(salt), ikm);
    h.expand(info, &mut out[..])
        .map_err(|_| Error::Backend("hkdf"))?;
    Ok(out)
}

/// KDF_RK: the next root key and a chain key.
fn root_step(root: &[u8; 32], dh: &Shared) -> Result<(Key, Key)> {
    let o = hkdf::<64>(root, &dh[..], b"nextssl double ratchet root")?;
    let part = |k: usize| Zeroizing::new(std::array::from_fn(|i| o[k + i]));
    Ok((part(0), part(32)))
}

/// KDF_CK: the next chain key and a message key.
fn chain_step(ck: &Key) -> Result<(Key, Key)> {
    Ok((hmac(&ck[..], &[&[2]])?, hmac(&ck[..], &[&[1]])?))
}

fn seal(mk: &Key, pt: &[u8], ad: &[&[u8]]) -> Result<Vec<u8>> {
    let k = hkdf::<80>(&[0; 32], &mk[..], b"nextssl double ratchet message")?;
    let aes = cbc::Encryptor::<Aes256>::new_from_slices(&k[..32], &k[64..]);
    let mut c = aes
        .map_err(|_| Error::Backend("aes"))?
        .encrypt_padded_vec::<Pkcs7>(pt);
    let tag = hmac(&k[32..64], &[&ad.concat(), &c])?;
    c.extend_from_slice(&tag[..]);
    Ok(c)
}

fn open(mk: &Key, c: &[u8], ad: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>> {
    let k = hkdf::<80>(&[0; 32], &mk[..], b"nextssl double ratchet message")?;
    let (c, tag) = c.split_at(c.len() - 32);
    if !nextssl_core::ct_eq(&hmac(&k[32..64], &[&ad.concat(), c])?[..], tag) {
        return Err(Error::AuthenticationFailed);
    }
    let aes = cbc::Decryptor::<Aes256>::new_from_slices(&k[..32], &k[64..]);
    let p = aes
        .map_err(|_| Error::Backend("aes"))?
        .decrypt_padded_vec::<Pkcs7>(c);
    p.map(Zeroizing::new)
        .map_err(|_| Error::AuthenticationFailed)
}

/// The state of one side.
#[derive(Clone)]
pub struct Ratchet {
    dhs: Zeroizing<Secret>,
    dhr: Option<Public>,
    root: Key,
    send: Option<Key>,
    receive: Option<Key>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: BTreeMap<(Public, u32), Key>,
}

impl Ratchet {
    /// The side that sends first: the shared key of the agreement, the prekey of the other side and a fresh key.
    pub fn initiator(root: &[u8; 32], peer: &[u8; 32], fresh: &[u8; 32]) -> Result<Self> {
        let (next, ck) = root_step(root, &dh(fresh, peer)?)?;
        let mut s = Self::responder(&next, fresh);
        (s.dhr, s.send) = (Some(*peer), Some(ck));
        Ok(s)
    }

    /// The other side, with the prekey it published.
    pub fn responder(root: &[u8; 32], prekey: &[u8; 32]) -> Self {
        Self {
            dhs: Zeroizing::new(*prekey),
            dhr: None,
            root: Zeroizing::new(*root),
            send: None,
            receive: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: BTreeMap::new(),
        }
    }

    /// Encrypts a message: header (key, length of the previous chain, number), ciphertext, tag. `ad` is the
    /// associated data of the agreement.
    pub fn encrypt(&mut self, pt: &[u8], ad: &[u8]) -> Result<Vec<u8>> {
        let ck = self
            .send
            .as_ref()
            .ok_or(Error::ProtocolAborted("nothing received yet"))?;
        let (ck, mk) = chain_step(ck)?;
        let ns = self.ns.checked_add(1).ok_or(Error::KeyExhausted)?;
        let head = [
            &public(&self.dhs)?[..],
            &self.pn.to_be_bytes(),
            &self.ns.to_be_bytes(),
        ]
        .concat();
        let c = seal(&mk, pt, &[ad, &head])?;
        (self.send, self.ns) = (Some(ck), ns);
        Ok([head, c].concat())
    }

    /// Keeps the keys of messages that have not arrived.
    fn skip(&mut self, until: u32) -> Result<()> {
        let (Some(mut ck), Some(r)) = (self.receive.clone(), self.dhr) else {
            return Ok(());
        };
        if until > self.nr
            && (until - self.nr > MAX_SKIP || self.skipped.len() > 2 * MAX_SKIP as usize)
        {
            return Err(Error::ProtocolAborted("too many skipped messages"));
        }
        while self.nr < until {
            let (next, mk) = chain_step(&ck)?;
            self.skipped.insert((r, self.nr), mk);
            (ck, self.nr) = (next, self.nr + 1);
        }
        self.receive = Some(ck);
        Ok(())
    }

    /// Decrypts a message, in any order. `fresh` is a new private key, used when the other side has moved to a new
    /// one. The state changes only when the message is authentic.
    pub fn decrypt(
        &mut self,
        msg: &[u8],
        ad: &[u8],
        fresh: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>> {
        nextssl_core::check_len("message", msg.len(), HEAD + 48, 1 << 30)?;
        let (head, c) = msg.split_at(HEAD);
        let r: Public = std::array::from_fn(|i| head[i]);
        let num = |k: usize| u32::from_be_bytes(std::array::from_fn(|i| head[k + i]));
        let (pn, n) = (num(32), num(36));
        if let Some(mk) = self.skipped.get(&(r, n)) {
            let p = open(mk, c, &[ad, head])?;
            self.skipped.remove(&(r, n));
            return Ok(p);
        }
        let mut s = self.clone();
        if s.dhr != Some(r) {
            s.skip(pn)?;
            (s.pn, s.ns, s.nr, s.dhr) = (s.ns, 0, 0, Some(r));
            let (root, ck) = root_step(&s.root, &dh(&s.dhs, &r)?)?;
            s.receive = Some(ck);
            s.dhs = Zeroizing::new(*fresh);
            let (root, ck) = root_step(&root, &dh(fresh, &r)?)?;
            (s.root, s.send) = (root, Some(ck));
        }
        if n < s.nr {
            return Err(Error::AuthenticationFailed);
        }
        s.skip(n)?;
        let ck = s
            .receive
            .as_ref()
            .ok_or(Error::ProtocolAborted("no receiving chain"))?;
        let (ck, mk) = chain_step(ck)?;
        let p = open(&mk, c, &[ad, head])?;
        (s.receive, s.nr) = (Some(ck), n + 1);
        *self = s;
        Ok(p)
    }
}

impl Alg {
    /// The first step of the ratchet: the next root key and the first chain key.
    fn exchange(&self, sk: &Secrets, pk: &Publics) -> Result<Zeroizing<Vec<u8>>> {
        let _ = self.first;
        let root = std::array::from_fn(|i| self.root[i]);
        let (r, c) = root_step(&root, &dh(&sk[0], &pk[0])?)?;
        Ok(Zeroizing::new([&r[..], &c[..]].concat()))
    }
}

struct Alg {
    first: bool,
    root: Vec<u8>,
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
    let root = params
        .opt_bytes("root")?
        .ok_or(Error::InvalidInput("the parameter root is missing"))?
        .to_vec();
    nextssl_core::check_len("root", root.len(), 32, 32)?;
    Ok(Box::new(Alg { first, root }))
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
            let (a, b) = (
                secrets(&h("client_sk")).unwrap(),
                secrets(&h("server_sk")).unwrap(),
            );
            let all = |s: &Secrets| -> Publics { std::array::from_fn(|i| public(&s[i]).unwrap()) };
            let (c, s) = (
                Alg {
                    first: true,
                    root: h("root"),
                },
                Alg {
                    first: false,
                    root: h("root"),
                },
            );
            assert_eq!(
                c.exchange(&a, &all(&b)).unwrap()[..],
                h("ss"),
                "{}",
                v["id"]
            );
            assert_eq!(
                s.exchange(&b, &all(&a)).unwrap()[..],
                h("ss"),
                "{}",
                v["id"]
            );
            let k = |n: &str| -> [u8; 32] { h(n).try_into().unwrap() };
            let fresh = |c: bool| k(if c { "client_next" } else { "server_next" });
            let start = || {
                (
                    Ratchet::initiator(&k("root"), &all(&b)[0], &a[0]).unwrap(),
                    Ratchet::responder(&k("root"), &b[0]),
                )
            };
            let msgs: Vec<(bool, Vec<u8>, Vec<u8>)> = v["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| {
                    (
                        m["side"] == "client",
                        unhex(&m["plaintext_hex"]),
                        unhex(&m["message_hex"]),
                    )
                })
                .collect();
            let (mut x, mut y) = start();
            assert!(y.encrypt(b"", b"").is_err());
            for (from_client, p, want) in &msgs {
                let (s, r) = if *from_client {
                    (&mut x, &mut y)
                } else {
                    (&mut y, &mut x)
                };
                let c = s.encrypt(p, &h("ad")).unwrap();
                assert_eq!(&c, want);
                let mut bad = c.clone();
                bad[45] ^= 1;
                assert!(r.decrypt(&bad, &h("ad"), &fresh(!from_client)).is_err());
                assert_eq!(
                    &r.decrypt(&c, &h("ad"), &fresh(!from_client)).unwrap()[..],
                    p
                );
                assert!(
                    r.decrypt(&c, &h("ad"), &fresh(!from_client)).is_err(),
                    "replay"
                );
            }
            // out of order and with a lost message; the last messages come from another key
            let (_, mut y) = start();
            let mut get = |i: usize, f: u8| {
                y.decrypt(
                    &msgs[i].2,
                    b"ad",
                    &if f == 0 { fresh(false) } else { [f; 32] },
                )
                .map(|p| p.to_vec())
            };
            assert_eq!(get(1, 0).unwrap(), msgs[1].1);
            assert_eq!(get(5, 1).unwrap(), msgs[5].1);
            assert_eq!(get(0, 1).unwrap(), msgs[0].1);
            assert_eq!(get(4, 1).unwrap(), msgs[4].1);
            assert!(get(0, 1).is_err());
        }
    }
}
