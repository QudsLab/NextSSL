//! Diffie-Hellman in the ristretto255 group.
//!
//! sk = canonical little-endian scalar 1..l-1 (32 bytes), pk = the 32-byte encoding of RFC 9496, secret = the encoding of
//! sk * peer, not hashed. The identity and invalid encodings are refused. seed = 64 bytes, reduced modulo l.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    traits::IsIdentity,
    Scalar,
};
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};

const SK: usize = 32;
const PK: usize = 32;
const SEED: usize = 64;

fn reduce(w: &[u8; SEED]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(w)
}

fn encode(s: &Scalar) -> [u8; SK] {
    s.to_bytes()
}

fn scalar(b: &[u8]) -> Result<Scalar> {
    let mut a = Zeroizing::new([0u8; SK]);
    a.copy_from_slice(b);
    Option::<Scalar>::from(Scalar::from_canonical_bytes(*a))
        .filter(|s| *s != Scalar::ZERO)
        .ok_or(Error::InvalidInput(
            "the private key is not a scalar 1..l-1",
        ))
}

fn base(s: &Scalar) -> [u8; PK] {
    RistrettoPoint::mul_base(s).compress().to_bytes()
}

fn multiply(s: &Scalar, p: &[u8]) -> Result<[u8; PK]> {
    let p = CompressedRistretto::from_slice(p)
        .ok()
        .and_then(|p| p.decompress())
        .filter(|p| !p.is_identity());
    let p = p.ok_or(Error::InvalidInput("the public key is not a valid element"))?;
    Ok((p * s).compress().to_bytes())
}

struct Dh;

impl Kex for Dh {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ss: Some(Len::fixed(PK)),
            seed: Some(Len::fixed(SEED)),
            ..Sizes::NONE
        }
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        let mut wide = Zeroizing::new([0u8; SEED]);
        wide.copy_from_slice(seed.as_bytes());
        let s = reduce(&wide);
        let sk = Zeroizing::new(encode(&s));
        scalar(&*sk)?;
        Ok((
            PublicKey::from_bytes(&base(&s), Len::fixed(PK))?,
            PrivateKey::from_bytes(&*sk, Len::fixed(SK))?,
        ))
    }

    fn agree(&self, sk: &PrivateKey, peer: &PublicKey) -> Result<SharedSecret> {
        Len::fixed(SK).check("private key", sk.len())?;
        Len::fixed(PK).check("public key", peer.len())?;
        let out = Zeroizing::new(multiply(&scalar(sk.as_bytes())?, peer.as_bytes())?);
        SharedSecret::from_bytes(&*out, Len::fixed(PK))
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn Kex>> {
    Ok(Box::new(Dh))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let sk = PrivateKey::from_bytes(&unhex(&v["sk_hex"]), Len::fixed(SK)).unwrap();
            let pk = PublicKey::from_bytes(&unhex(&v["peer_pk_hex"]), Len::fixed(PK)).unwrap();
            assert_eq!(
                Dh.agree(&sk, &pk).unwrap().as_bytes(),
                unhex(&v["ss_hex"]),
                "{}",
                v["id"]
            );
        }
    }

    #[test]
    fn bad_input_is_refused() {
        let sk = |b: u8| PrivateKey::from_bytes(&[b; SK], Len::fixed(SK)).unwrap();
        let pk = |b: u8| PublicKey::from_bytes(&[b; PK], Len::fixed(PK)).unwrap();
        let (good, _) = Dh
            .keypair_from_seed(&Seed::from_bytes(&[1; SEED], Len::fixed(SEED)).unwrap())
            .unwrap();
        assert!(Dh.agree(&sk(0), &good).is_err());
        assert!(Dh.agree(&sk(255), &good).is_err());
        assert!(Dh.agree(&sk(1), &pk(0)).is_err());
        assert!(Dh.agree(&sk(1), &pk(255)).is_err());
    }
}
