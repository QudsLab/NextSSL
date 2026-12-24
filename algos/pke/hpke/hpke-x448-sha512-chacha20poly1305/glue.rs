//! HPKE (RFC 9180) base mode with DHKEM(X448, HKDF-SHA512), HKDF-SHA512 and ChaCha20-Poly1305. The scheme steps follow
//! RFC 9180; the big-number or group arithmetic is the crate named in algo.toml. The label is the HPKE info string, the
//! AAD is empty; ciphertext = encapsulated key, then the AEAD output.

use chacha20poly1305::aead::{Aead as _, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305 as Aead;
use hkdf::Hkdf;
use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use sha2::Sha512;

const PK: usize = 56;
const SK: usize = 56;
const TAG: usize = 16;
const MAX_PT: usize = 1 << 16;
const MAX_INFO: usize = 1 << 16;
const KEM: &[u8] = b"KEM\x00\x21";
const SUITE: &[u8] = b"HPKE\x00\x21\x00\x03\x00\x03";
type Kdf = Hkdf<Sha512>;

fn extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let full = Zeroizing::new([b"HPKE-v1", suite, label, ikm].concat());
    Zeroizing::new(Kdf::extract(Some(salt), &full).0.to_vec())
}

fn expand<const N: usize>(
    suite: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0; N]);
    let bad = Error::Backend("hkdf");
    let Ok(h) = Kdf::from_prk(prk) else {
        return Err(bad);
    };
    let len = (N as u16).to_be_bytes();
    h.expand_multi_info(&[&len, b"HPKE-v1", suite, label, info], &mut out[..])
        .map_err(|_| bad)?;
    Ok(out)
}

/// DeriveKeyPair of RFC 9180, section 7.1.3.
fn derive(ikm: &[u8]) -> Result<(Zeroizing<[u8; SK]>, [u8; PK])> {
    let sk = expand::<SK>(KEM, &extract(KEM, b"", b"dkp_prk", ikm), b"sk", b"")?;
    let pk = x448::x448(*sk, x448::X448_BASEPOINT_BYTES).ok_or(Error::Backend("x448"))?;
    Ok((sk, pk))
}

fn dh(sk: &[u8; SK], pk: &[u8; PK]) -> Result<Zeroizing<[u8; PK]>> {
    match x448::x448(*sk, *pk) {
        Some(s) if !nextssl_core::ct_eq(&s, &[0; PK]) => Ok(Zeroizing::new(s)),
        _ => Err(Error::InvalidInput("low-order point")),
    }
}

type KeyNonce = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>);

/// Key and nonce of the base mode from the Diffie-Hellman value.
fn context(dh: &[u8], enc: &[u8], pk: &[u8], info: &[u8]) -> Result<KeyNonce> {
    let prk = extract(KEM, b"", b"eae_prk", dh);
    let shared = expand::<64>(KEM, &prk, b"shared_secret", &[enc, pk].concat())?;
    let ctx = [
        &[0][..],
        &extract(SUITE, b"", b"psk_id_hash", b""),
        &extract(SUITE, b"", b"info_hash", info),
    ]
    .concat();
    let secret = extract(SUITE, &shared[..], b"secret", b"");
    Ok((
        expand(SUITE, &secret, b"key", &ctx)?,
        expand(SUITE, &secret, b"base_nonce", &ctx)?,
    ))
}

fn seal(ikm: &[u8], pk: &[u8; PK], info: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let (e, enc) = derive(ikm)?;
    let (key, nonce) = context(&dh(&e, pk)?[..], &enc, pk, info)?;
    let c = Aead::new(&(*key).into()).encrypt(&(*nonce).into(), Payload { msg: pt, aad });
    Ok([&enc[..], &c.map_err(|_| Error::Backend("aead"))?].concat())
}

fn open(sk: &[u8; SK], info: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (enc, c) = ct.split_at(PK);
    let pk = x448::x448(*sk, x448::X448_BASEPOINT_BYTES).ok_or(Error::Backend("x448"))?;
    let s = dh(sk, &std::array::from_fn(|i| enc[i])).map_err(|_| Error::AuthenticationFailed)?;
    let (key, nonce) = context(&s[..], enc, &pk, info)?;
    let p = Aead::new(&(*key).into()).decrypt(&(*nonce).into(), Payload { msg: c, aad });
    p.map(Zeroizing::new)
        .map_err(|_| Error::AuthenticationFailed)
}

struct Alg;

impl Pke for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ct: Some(Len::range(PK + TAG, PK + TAG + MAX_PT)),
            out: Some(Len::range(0, MAX_PT)),
            ctx: Some(Len::range(0, MAX_INFO)),
            ..Sizes::NONE
        }
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let mut ikm = Zeroizing::new([0; 56]);
        rng.fill(&mut ikm[..])?;
        let (sk, pk) = derive(&ikm[..])?;
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk[..], Len::fixed(SK))?,
        ))
    }

    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        Len::fixed(PK).check("pk", pk.len())?;
        nextssl_core::check_len("plaintext", pt.len(), 0, MAX_PT)?;
        nextssl_core::check_len("label", label.len(), 0, MAX_INFO)?;
        let mut ikm = Zeroizing::new([0; 56]);
        rng.fill(&mut ikm[..])?;
        seal(
            &ikm[..],
            &std::array::from_fn(|i| pk.as_bytes()[i]),
            label,
            b"",
            pt,
        )
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Len::fixed(SK).check("sk", sk.len())?;
        nextssl_core::check_len("ciphertext", ct.len(), PK + TAG, PK + TAG + MAX_PT)?;
        nextssl_core::check_len("label", label.len(), 0, MAX_INFO)?;
        let sk = Zeroizing::new(std::array::from_fn(|i| sk.as_bytes()[i]));
        open(&sk, label, b"", ct)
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

    /// The base mode vectors of the RFC's authors, first message of the context.
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[n]);
            let (sk, pk) = derive(&h("ikm_r_hex")).unwrap();
            assert_eq!((sk.to_vec(), pk.to_vec()), (h("sk_hex"), h("pk_hex")));
            let c = seal(
                &h("ikm_e_hex"),
                &pk,
                &h("label_hex"),
                &h("aad_hex"),
                &h("msg_hex"),
            )
            .unwrap();
            assert_eq!(c, h("ct_hex"));
            assert_eq!(
                open(&sk, &h("label_hex"), &h("aad_hex"), &c).unwrap()[..],
                h("msg_hex")
            );
            assert!(open(&sk, &h("label_hex"), b"", &c).is_err());
        }
    }
}
