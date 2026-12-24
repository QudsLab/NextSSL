//! ntor handshake of Tor (ntor-curve25519-sha256-1). The scheme steps follow tor 0.4.8.17, src/test/ntor_ref.py and
//! onion_ntor.c; the big-number or group arithmetic is the crate named in algo.toml. Keys: static key followed by the
//! ephemeral key; the static key of the relay (server) is its onion key B, the client has none (its first half is not
//! used). `node_id` is the 20-byte identity digest of the relay. The registry interface gives the 72 bytes of key
//! material; `request`, `reply` and `accept` are the messages with the authentication of the relay.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac as _};
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

const SK: usize = 64;
const PK: usize = 64;
const SS: usize = 72;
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

const ID: &[u8] = b"ntor-curve25519-sha256-1";
const NODE: usize = 20;

fn hmac(key: &[&[u8]], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>> {
    let m = <Hmac<Sha256> as KeyInit>::new_from_slice(&key.concat());
    let mut m = m.map_err(|_| Error::Backend("hmac"))?;
    parts.iter().for_each(|p| m.update(p));
    Ok(Zeroizing::new(m.finalize().into_bytes().into()))
}

/// The public values of a run: relay identity, relay onion key B, client X, relay Y.
struct Transcript<'a> {
    id: &'a [u8],
    b: Public,
    x: Public,
    y: Public,
}

/// The key material and the authentication value of the relay, from EXP(X,y) and EXP(X,b).
fn finish(
    xy: &Shared,
    xb: &Shared,
    t: &Transcript,
) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Secret>)> {
    let input = Zeroizing::new([&xy[..], &xb[..], t.id, &t.b, &t.x, &t.y, ID].concat());
    let verify = hmac(&[ID, b":verify"], &[&input])?;
    let auth = hmac(
        &[ID, b":mac"],
        &[&verify[..], t.id, &t.b, &t.y, &t.x, ID, b"Server"],
    )?;
    let mut keys = Zeroizing::new(vec![0; SS]);
    Hkdf::<Sha256>::new(Some(&[ID, b":key_extract"].concat()), &input)
        .expand_multi_info(&[ID, b":key_expand"], &mut keys)
        .map_err(|_| Error::Backend("hkdf"))?;
    Ok((keys, auth))
}

/// The CREATE message of the client: relay identity, relay key B, X.
pub fn request(id: &[u8; NODE], b: &[u8; 32], x: &[u8; 32]) -> Result<Vec<u8>> {
    Ok([&id[..], b, &public(x)?].concat())
}

/// The relay: checks the request, returns the key material and the CREATED message. `b` is the onion key, `y`
/// a fresh key.
pub fn reply(
    id: &[u8; NODE],
    b: &[u8; 32],
    y: &[u8; 32],
    msg: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    Len::fixed(NODE + 64).check("message", msg.len())?;
    let x: Public = std::array::from_fn(|i| msg[NODE + 32 + i]);
    let t = Transcript {
        id,
        b: public(b)?,
        x,
        y: public(y)?,
    };
    if msg[..NODE] != id[..] || msg[NODE..NODE + 32] != t.b {
        return Err(Error::InvalidInput("the message is for another relay"));
    }
    let (keys, auth) = finish(&dh(y, &x)?, &dh(b, &x)?, &t)?;
    Ok((keys, [&t.y[..], &auth[..]].concat()))
}

/// The client: checks the CREATED message and returns the key material.
pub fn accept(
    id: &[u8; NODE],
    b: &[u8; 32],
    x: &[u8; 32],
    msg: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    Len::fixed(64).check("message", msg.len())?;
    let y: Public = std::array::from_fn(|i| msg[i]);
    let t = Transcript {
        id,
        b: *b,
        x: public(x)?,
        y,
    };
    let (keys, auth) = finish(&dh(x, &y)?, &dh(x, b)?, &t)?;
    if !nextssl_core::ct_eq(&auth[..], &msg[32..]) {
        return Err(Error::AuthenticationFailed);
    }
    Ok(keys)
}

impl Alg {
    fn exchange(&self, sk: &Secrets, pk: &Publics) -> Result<Zeroizing<Vec<u8>>> {
        let id = &self.node_id[..];
        let (keys, _) = if self.first {
            finish(
                &dh(&sk[1], &pk[1])?,
                &dh(&sk[1], &pk[0])?,
                &Transcript {
                    id,
                    b: pk[0],
                    x: public(&sk[1])?,
                    y: pk[1],
                },
            )?
        } else {
            let (b, y) = (public(&sk[0])?, public(&sk[1])?);
            finish(
                &dh(&sk[1], &pk[1])?,
                &dh(&sk[0], &pk[1])?,
                &Transcript { id, b, x: pk[1], y },
            )?
        };
        Ok(keys)
    }
}

struct Alg {
    first: bool,
    node_id: Vec<u8>,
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
    let node_id = params
        .opt_bytes("node_id")?
        .ok_or(Error::InvalidInput("the parameter node_id is missing"))?
        .to_vec();
    nextssl_core::check_len("node_id", node_id.len(), 20, 20)?;
    Ok(Box::new(Alg { first, node_id }))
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
                    node_id: h("node_id"),
                },
                Alg {
                    first: false,
                    node_id: h("node_id"),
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
            let id: [u8; NODE] = h("node_id").try_into().unwrap();
            let (bk, y, x) = (b[0], b[1], a[1]);
            let r = request(&id, &public(&bk).unwrap(), &x).unwrap();
            assert_eq!(r, h("request"));
            let (keys, mut m) = reply(&id, &bk, &y, &r).unwrap();
            assert_eq!((&m, &keys[..]), (&h("reply"), &h("ss")[..]));
            let accept = |m: &[u8]| accept(&id, &public(&bk).unwrap(), &x, m);
            assert_eq!(accept(&m).unwrap(), keys);
            m[40] ^= 1;
            assert_eq!(accept(&m).unwrap_err(), Error::AuthenticationFailed);
            assert!(reply(&[0; NODE], &bk, &y, &r).is_err());
        }
    }
}
