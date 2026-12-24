//! PQXDH key agreement (X25519, SHA-512, ML-KEM-1024). The scheme steps follow the specification, revision 3; the
//! big-number or group arithmetic is the crate named in algo.toml. Key pair of the responder: identity key, signed
//! prekey, one-time prekey and ML-KEM-1024 prekey (private: 64-byte seed). Ciphertext: identity key and ephemeral key
//! of the initiator, then the KEM ciphertext. The interface of the registry makes a new identity key for every call, so
//! the sender is anonymous there; `initiate` takes the identity key. The signatures of the prekeys are not part of this
//! crate and must be checked by the caller.

use hkdf::Hkdf;
use ml_kem::ml_kem_1024::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport};
use nextssl_core::{
    Ciphertext, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes,
    Zeroizing,
};
use sha2::Sha512;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

const PK: usize = 1664;
const SK: usize = 160;
const CT: usize = 1632;
const SS: usize = 32;
const SEED: usize = 160;
const COINS: usize = 96;

fn kem_public(b: &[u8]) -> Result<EncapsulationKey> {
    let k = b
        .try_into()
        .map_err(|_| Error::InvalidInput("ML-KEM key"))?;
    EncapsulationKey::new(&k)
        .map_err(|_| Error::InvalidInput("the ML-KEM public key failed validation"))
}

fn kem_private(seed: &[u8]) -> Result<DecapsulationKey> {
    let s = seed
        .try_into()
        .map_err(|_| Error::InvalidInput("ML-KEM seed"))?;
    Ok(DecapsulationKey::from_seed(s))
}

fn kem_open(sk: &DecapsulationKey, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let c = ct
        .try_into()
        .map_err(|_| Error::InvalidInput("ML-KEM ciphertext"))?;
    Ok(Zeroizing::new(sk.decapsulate(&c).to_vec()))
}

fn kem_seal(pk: &EncapsulationKey, m: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let m = m
        .try_into()
        .map_err(|_| Error::InvalidInput("ML-KEM coins"))?;
    let (c, k) = pk.encapsulate_deterministic(&m);
    Ok((c.to_vec(), Zeroizing::new(k.to_vec())))
}

/// Public key and private key, or ciphertext and secret.
type Pair = (Vec<u8>, Zeroizing<Vec<u8>>);
type Secret = Zeroizing<[u8; 32]>;

fn public(sk: &[u8]) -> [u8; 32] {
    XPublic::from(&StaticSecret::from(std::array::from_fn(|i| sk[i]))).to_bytes()
}

/// X25519; a low-order point is an error.
fn dh(sk: &[u8], pk: &[u8]) -> Result<Secret> {
    let s = StaticSecret::from(std::array::from_fn(|i| sk[i]));
    let s = s.diffie_hellman(&XPublic::from(std::array::from_fn(|i| pk[i])));
    if !s.was_contributory() {
        return Err(Error::InvalidInput("low-order point"));
    }
    Ok(Zeroizing::new(s.to_bytes()))
}

/// The key from DH1 to DH4 and the secret of the KEM.
fn derive(dh: [Secret; 4], kem: &[u8], info: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut km = Zeroizing::new(vec![0xff; 32]);
    dh.iter().for_each(|p| km.extend_from_slice(&p[..]));
    km.extend_from_slice(kem);
    let mut out = Zeroizing::new(vec![0; SS]);
    Hkdf::<Sha512>::new(Some(&[0; 64]), &km)
        .expand(info, &mut out)
        .map_err(|_| Error::Backend("hkdf"))?;
    Ok(out)
}

fn generate(seed: &[u8]) -> Result<Pair> {
    let mut pk: Vec<u8> = seed[..96].chunks_exact(32).flat_map(public).collect();
    pk.extend_from_slice(&kem_private(&seed[96..])?.encapsulation_key().to_bytes());
    Ok((pk, Zeroizing::new(seed.to_vec())))
}

/// The initiator (Alice) with her identity key `coins[..32]`, a fresh ephemeral key and fresh KEM coins. The
/// caller must have checked the signatures of the prekeys (XEdDSA with the identity key of the responder).
fn encapsulate(pk: &[u8], coins: &[u8], info: &[u8]) -> Result<Pair> {
    let (ik, ek) = (&coins[..32], &coins[32..64]);
    let (their_ik, spk, opk) = (&pk[..32], &pk[32..64], &pk[64..96]);
    let (c, k) = kem_seal(&kem_public(&pk[96..])?, &coins[64..])?;
    let ss = derive(
        [dh(ik, spk)?, dh(ek, their_ik)?, dh(ek, spk)?, dh(ek, opk)?],
        &k,
        info,
    )?;
    Ok(([&public(ik)[..], &public(ek), &c].concat(), ss))
}

/// The responder (Bob).
fn decapsulate(sk: &[u8], ct: &[u8], info: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (ik, spk, opk) = (&sk[..32], &sk[32..64], &sk[64..96]);
    let (their_ik, ek) = (&ct[..32], &ct[32..64]);
    let k = kem_open(&kem_private(&sk[96..])?, &ct[64..])?;
    derive(
        [dh(spk, their_ik)?, dh(ik, ek)?, dh(spk, ek)?, dh(opk, ek)?],
        &k,
        info,
    )
}

/// Encapsulation as the owner of the identity key `identity`, with the rest from `coins` (ephemeral key, then the
/// KEM coins). The first 32 bytes of the ciphertext are the identity of the sender.
pub fn initiate(
    identity: &[u8; 32],
    pk: &PublicKey,
    coins: &[u8; 64],
    info: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    Len::fixed(PK).check("pk", pk.len())?;
    let all = Zeroizing::new([&identity[..], &coins[..]].concat());
    encapsulate(pk.as_bytes(), &all, info)
}

struct Alg {
    info: Vec<u8>,
}

impl Kem for Alg {
    fn sizes(&self) -> Sizes {
        let l = |n| Some(Len::fixed(n));
        Sizes {
            pk: l(PK),
            sk: l(SK),
            ct: l(CT),
            ss: l(SS),
            seed: l(SEED),
            coins: l(COINS),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        let (pk, sk) = generate(seed.as_bytes())?;
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    fn encaps_from_coins(
        &self,
        pk: &PublicKey,
        coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        Len::fixed(PK).check("pk", pk.len())?;
        Len::fixed(COINS).check("coins", coins.len())?;
        let (ct, ss) = encapsulate(pk.as_bytes(), coins.as_bytes(), &self.info)?;
        Ok((
            Ciphertext::from_bytes(&ct, Len::fixed(CT))?,
            SharedSecret::from_bytes(&ss, Len::fixed(SS))?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::fixed(CT).check("ct", ct.len())?;
        let ss = decapsulate(sk.as_bytes(), ct.as_bytes(), &self.info)?;
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Kem>> {
    let info = params
        .opt_bytes("info")?
        .unwrap_or(b"nextssl_CURVE25519_SHA-512_ML-KEM-1024")
        .to_vec();
    nextssl_core::check_len("info", info.len(), 0, 65535)?;
    Ok(Box::new(Alg { info }))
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
            let (pk, sk) = generate(&h("seed")).unwrap();
            assert_eq!((&pk, &sk[..]), (&h("pk"), &h("sk")[..]), "{}", v["id"]);
            assert_eq!(decapsulate(&sk, &h("ct"), &h("info")).unwrap()[..], h("ss"));
            let pk = PublicKey::from_bytes(&pk, Len::fixed(PK)).unwrap();
            let (ct, ss) = initiate(&[7; 32], &pk, &[8; 64], &h("info")).unwrap();
            assert_eq!(ct[..32], public(&[7; 32]));
            assert_eq!(decapsulate(&sk, &ct, &h("info")).unwrap(), ss);
            assert_ne!(decapsulate(&sk, &ct, b"other").unwrap(), ss);
        }
    }
}
