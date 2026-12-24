//! Full Unified Model, C(2e, 2s, ECC CDH), over P-256 with the one-step SHA-256 key derivation. The scheme steps follow
//! the standard; the big-number or group arithmetic is the crate named in algo.toml. Keys: static key followed by the
//! ephemeral key. `other_info` is the FixedInfo string of the key derivation; put the identities of both sides into it.

use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey as PublicPoint, SecretKey};
use sha2::{Digest, Sha256};

const SK: usize = 64;
const PK: usize = 130;
const SS: usize = 32;
type Secret = [u8; 32];
type Public = [u8; 65];

/// ECC CDH: the x coordinate of the product.
fn dh(sk: &[u8; 32], pk: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>> {
    let pk = PublicPoint::from_sec1_bytes(pk).map_err(|_| Error::InvalidInput("invalid point"))?;
    let s =
        p256::elliptic_curve::ecdh::diffie_hellman(scalar(sk)?.to_nonzero_scalar(), pk.as_affine());
    Ok(Zeroizing::new((*s.raw_secret_bytes()).into()))
}

fn scalar(sk: &[u8; 32]) -> Result<SecretKey> {
    SecretKey::from_slice(sk).map_err(|_| Error::InvalidInput("the private key is not in range"))
}

fn public(sk: &[u8; 32]) -> Result<[u8; 65]> {
    let p = scalar(sk)?.public_key().to_sec1_point(false);
    p.as_bytes()
        .try_into()
        .map_err(|_| Error::Backend("point encoding"))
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
        std::array::from_fn(|j| b[i * 65 + j])
    }))
}

impl Alg {
    /// Z = Ze || Zs, then the one-step key derivation.
    fn exchange(&self, sk: &Secrets, pk: &Publics) -> Result<Zeroizing<Vec<u8>>> {
        let _ = self.first;
        let mut h = Sha256::new();
        h.update(1u32.to_be_bytes());
        h.update(&dh(&sk[1], &pk[1])?[..]);
        h.update(&dh(&sk[0], &pk[0])?[..]);
        h.update(&self.other_info);
        Ok(Zeroizing::new(h.finalize().to_vec()))
    }
}

struct Alg {
    first: bool,
    other_info: Vec<u8>,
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
    let other_info = params.opt_bytes("other_info")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("other_info", other_info.len(), 0, 65535)?;
    Ok(Box::new(Alg { first, other_info }))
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
                    other_info: h("other_info"),
                },
                Alg {
                    first: false,
                    other_info: h("other_info"),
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
            assert!(publics(&[4; PK]).and_then(|p| c.exchange(&a, &p)).is_err());
        }
    }
}
