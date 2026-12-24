//! X3DH key agreement (X25519, SHA-256). The scheme steps follow the specification, revision 1; the big-number or group
//! arithmetic is the crate named in algo.toml. Keys: three X25519 keys, identity key, then signed prekey (responder) or
//! ephemeral key (initiator), then one-time prekey (not used for the initiator). `info` names the application. The
//! signature of the signed prekey (XEdDSA) is not part of this crate and must be checked by the caller, else the
//! exchange has no forward secrecy against an active attacker.

use hkdf::Hkdf;
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

const SK: usize = 96;
const PK: usize = 96;
const SS: usize = 32;
type Secret = [u8; 32];
type Public = [u8; 32];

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

/// The private keys of one side: identity key, signed prekey (responder) or ephemeral key (initiator), one-time prekey (responder; not used for the initiator).
type Secrets = Zeroizing<[Secret; 3]>;
type Publics = [Public; 3];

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

/// The key from the agreed values, in the order DH1, DH2, DH3 and DH4 when there is a one-time prekey.
fn derive(info: &[u8], parts: &[Zeroizing<Secret>]) -> Result<Zeroizing<Vec<u8>>> {
    let mut km = Zeroizing::new(vec![0xff; 32]);
    parts.iter().for_each(|p| km.extend_from_slice(&p[..]));
    let mut out = Zeroizing::new(vec![0; SS]);
    Hkdf::<Sha256>::new(Some(&[0; 32]), &km)
        .expand(info, &mut out)
        .map_err(|_| Error::Backend("hkdf"))?;
    Ok(out)
}

/// The initiator (Alice): `ik` is the identity key and `ek` a fresh key; the peer is given by its identity key,
/// signed prekey and one-time prekey if the server had one left. The caller must have checked the signature of the
/// signed prekey (XEdDSA with the identity key).
pub fn initiate(
    ik: &[u8; 32],
    ek: &[u8; 32],
    peer: [&[u8; 32]; 2],
    one_time: Option<&[u8; 32]>,
    info: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut v = vec![dh(ik, peer[1])?, dh(ek, peer[0])?, dh(ek, peer[1])?];
    if let Some(o) = one_time {
        v.push(dh(ek, o)?);
    }
    derive(info, &v)
}

/// The responder (Bob): his identity key and signed prekey, the one-time prekey the initiator used, and the identity
/// and ephemeral public keys of the initiator.
pub fn respond(
    sk: [&[u8; 32]; 2],
    one_time: Option<&[u8; 32]>,
    peer: [&[u8; 32]; 2],
    info: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut v = vec![
        dh(sk[1], peer[0])?,
        dh(sk[0], peer[1])?,
        dh(sk[1], peer[1])?,
    ];
    if let Some(o) = one_time {
        v.push(dh(o, peer[1])?);
    }
    derive(info, &v)
}

impl Alg {
    fn exchange(&self, sk: &Secrets, pk: &Publics) -> Result<Zeroizing<Vec<u8>>> {
        if self.first {
            initiate(&sk[0], &sk[1], [&pk[0], &pk[1]], Some(&pk[2]), &self.info)
        } else {
            respond([&sk[0], &sk[1]], Some(&sk[2]), [&pk[0], &pk[1]], &self.info)
        }
    }
}

struct Alg {
    first: bool,
    info: Vec<u8>,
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
    let info = params.opt_bytes("info")?.unwrap_or(b"X3DH").to_vec();
    nextssl_core::check_len("info", info.len(), 0, 65535)?;
    Ok(Box::new(Alg { first, info }))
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
                    info: h("info"),
                },
                Alg {
                    first: false,
                    info: h("info"),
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
            let (pa, pb) = (all(&a), all(&b));
            let x = initiate(&a[0], &a[1], [&pb[0], &pb[1]], None, &h("info")).unwrap();
            let y = respond([&b[0], &b[1]], None, [&pa[0], &pa[1]], &h("info")).unwrap();
            assert_eq!(
                (&x[..], &y[..]),
                (&h("ss_no_one_time")[..], &h("ss_no_one_time")[..])
            );
        }
    }
}
