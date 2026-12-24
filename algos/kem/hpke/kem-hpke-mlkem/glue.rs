//! ML-KEM-768 as HPKE KEM 0x0041. The scheme steps follow the draft and the crate hpke 0.15.1, src/kem/mlkem.rs; the
//! big-number or group arithmetic is the crate named in algo.toml. The private key is the 64-byte seed d || z; the seed
//! of `keygen_from_seed` is the input key material of DeriveKeyPair. The HPKE key schedule is in the hpke-* algorithms.

use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport};
use nextssl_core::{
    Ciphertext, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes,
    Zeroizing,
};
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;

const PK: usize = 1184;
const SK: usize = 64;
const CT: usize = 1088;
const SS: usize = 32;
const SEED: usize = 64;
const COINS: usize = 32;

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

/// DeriveKeyPair: SHAKE256 LabeledDerive of the input key material.
fn generate(ikm: &[u8]) -> Result<Pair> {
    let label = b"DeriveKeyPair";
    let mut h = Shake256::default();
    let parts: [&[u8]; 6] = [
        ikm,
        b"HPKE-v1",
        b"KEM\x00\x41",
        &[0, label.len() as u8],
        label,
        &[0, SK as u8],
    ];
    parts.iter().for_each(|p| h.update(p));
    let mut sk = Zeroizing::new(vec![0; SK]);
    h.finalize_xof().read(&mut sk);
    let pk = kem_private(&sk)?.encapsulation_key().to_bytes().to_vec();
    Ok((pk, sk))
}

fn encapsulate(pk: &[u8], coins: &[u8]) -> Result<Pair> {
    kem_seal(&kem_public(pk)?, coins)
}

fn decapsulate(sk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    kem_open(&kem_private(sk)?, ct)
}

struct Alg;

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
        let (ct, ss) = encapsulate(pk.as_bytes(), coins.as_bytes())?;
        Ok((
            Ciphertext::from_bytes(&ct, Len::fixed(CT))?,
            SharedSecret::from_bytes(&ss, Len::fixed(SS))?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::fixed(CT).check("ct", ct.len())?;
        let ss = decapsulate(sk.as_bytes(), ct.as_bytes())?;
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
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

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[format!("{n}_hex")]);
            let (pk, sk) = generate(&h("seed")).unwrap();
            assert_eq!((&pk, &sk[..]), (&h("pk"), &h("sk")[..]), "{}", v["id"]);
            let (ct, ss) = encapsulate(&pk, &h("coins")).unwrap();
            assert_eq!((&ct, &ss[..]), (&h("ct"), &h("ss")[..]), "{}", v["id"]);
            assert_eq!(decapsulate(&sk, &ct).unwrap(), ss);
        }
    }
}
