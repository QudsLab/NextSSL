//! ECIES of SEC 1 over P-256. Follows SEC 1 version 2.0, section 5.1. Choices of the standard: elliptic curve cofactor
//! Diffie-Hellman, ANSI X9.63 KDF with SHA-256 and empty SharedInfo1, AES-128 in CTR mode with a zero counter,
//! HMAC-SHA-256 with a 32-byte key and tag; the label is SharedInfo2. The ciphertext is R (65 bytes, uncompressed) ||
//! EM || D.

use hmac::{Hmac, KeyInit, Mac};
use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey as Point, SecretKey};
use sha2::{Digest, Sha256};

const PK: Len = Len::fixed(65);
const SK: Len = Len::fixed(32);
const MAX: usize = 1 << 20;
const OUT: Len = Len::range(0, MAX);
const CT: Len = Len::range(97, 97 + MAX);
const CTX: Len = Len::range(0, 1 << 16);

/// The encryption key (16 bytes) and the MAC key (32 bytes).
fn keys(own: &SecretKey, peer: &Point) -> Zeroizing<[u8; 48]> {
    let z = p256::elliptic_curve::ecdh::diffie_hellman(own.to_nonzero_scalar(), peer.as_affine());
    let mut out = Zeroizing::new([0u8; 48]);
    for (i, c) in (1u32..).zip(out.chunks_mut(32)) {
        let h = Zeroizing::new(<[u8; 32]>::from(
            Sha256::new()
                .chain_update(z.raw_secret_bytes())
                .chain_update(i.to_be_bytes())
                .finalize(),
        ));
        c.copy_from_slice(&h[..c.len()]);
    }
    out
}

fn crypt(key: &[u8], data: &mut [u8]) -> Result<()> {
    use ctr::cipher::{KeyIvInit, StreamCipher};
    let c = ctr::Ctr128BE::<aes::Aes128>::new_from_slices(key, &[0; 16]);
    c.map_err(|_| Error::Backend("aes key"))?
        .apply_keystream(data);
    Ok(())
}

fn tag(key: &[u8], em: &[u8], label: &[u8]) -> Result<[u8; 32]> {
    let mut h =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| Error::Backend("hmac key"))?;
    h.update(em);
    h.update(label);
    Ok(h.finalize().into_bytes().into())
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let mut b = Zeroizing::new([0u8; 32]);
    for _ in 0..100 {
        rng.fill(&mut b[..])?;
        if let Ok(k) = SecretKey::from_slice(&b[..]) {
            return Ok((k.public_key().to_sec1_point(false).as_bytes().to_vec(), b));
        }
    }
    Err(Error::EntropyFailure("no usable private key"))
}

fn encrypt(pk: &[u8], pt: &[u8], label: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let peer = Point::from_sec1_bytes(pk).map_err(|_| Error::InvalidInput("invalid public key"))?;
    let (mut out, k) = generate(rng)?;
    let k = keys(
        &SecretKey::from_slice(&k[..]).map_err(|_| Error::Backend("ephemeral key"))?,
        &peer,
    );
    out.extend_from_slice(pt);
    crypt(&k[..16], &mut out[65..])?;
    let d = tag(&k[16..], &out[65..], label)?;
    out.extend_from_slice(&d);
    Ok(out)
}

fn decrypt(sk: &[u8], ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let sk = SecretKey::from_slice(sk).map_err(|_| Error::InvalidInput("invalid private key"))?;
    let (r, rest) = ct.split_at(65);
    let (em, d) = rest.split_at(rest.len() - 32);
    let k = keys(
        &sk,
        &Point::from_sec1_bytes(r).map_err(|_| Error::AuthenticationFailed)?,
    );
    if !nextssl_core::ct_eq(&tag(&k[16..], em, label)?, d) {
        return Err(Error::AuthenticationFailed);
    }
    let mut out = Zeroizing::new(em.to_vec());
    crypt(&k[..16], &mut out)?;
    Ok(out)
}

struct Alg;

impl Pke for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            ct: Some(CT),
            out: Some(OUT),
            ctx: Some(CTX),
            ..Sizes::NONE
        }
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let (pk, sk) = generate(rng)?;
        Ok((
            PublicKey::from_bytes(&pk, PK)?,
            PrivateKey::from_bytes(&sk[..], SK)?,
        ))
    }

    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        PK.check("pk", pk.len())?;
        OUT.check("plaintext", pt.len())?;
        CTX.check("label", label.len())?;
        encrypt(pk.as_bytes(), pt, label, rng)
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        SK.check("sk", sk.len())?;
        CT.check("ct", ct.len())?;
        CTX.check("label", label.len())?;
        decrypt(sk.as_bytes(), ct, label)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pke>> {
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

    struct Fixed(Vec<u8>);
    impl EntropySource for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            out.copy_from_slice(&self.0);
            Ok(())
        }
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[n]);
            let (sk, pk) = (
                PrivateKey::from_bytes(&h("sk_hex"), SK).unwrap(),
                PublicKey::from_bytes(&h("pk_hex"), PK).unwrap(),
            );
            let mut ct = Alg
                .encrypt(
                    &pk,
                    &h("msg_hex"),
                    &h("label_hex"),
                    &mut Fixed(h("rnd_hex")),
                )
                .unwrap();
            assert_eq!(ct, h("ct_hex"));
            assert_eq!(
                Alg.decrypt(&sk, &ct, &h("label_hex")).unwrap()[..],
                h("msg_hex")
            );
            for i in [0, 1, 40, 64, ct.len() - 1] {
                ct[i] ^= 1;
                assert_eq!(
                    Alg.decrypt(&sk, &ct, &h("label_hex")).err(),
                    Some(Error::AuthenticationFailed)
                );
                ct[i] ^= 1;
            }
            assert!(Alg.decrypt(&sk, &ct, b"other").is_err());
        }
    }
}
