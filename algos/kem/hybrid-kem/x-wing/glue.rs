//! Adapter: RustCrypto `x-wing` 0.1.1 (X-Wing hybrid KEM, draft-connolly-cfrg-xwing-kem-06: ML-KEM-768 + X25519 with
//! a SHA3-256 combiner) -> nextssl `Kem`. Glue only.
//! sk = the 32-byte decapsulation seed, pk = 1216 bytes (ML-KEM-768 ek || X25519 pk), ct = 1120 bytes, ss = 32 bytes;
//! seed = sk (32), coins = 64 bytes (32 for ML-KEM, 32 for the ephemeral X25519 key, as the draft's eseed).

use nextssl_core::{
    Ciphertext, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes,
    Zeroizing,
};
use x_wing::{Decapsulate, DecapsulationKey, Decapsulator, EncapsulationKey, KeyExport};

const PK: usize = x_wing::ENCAPSULATION_KEY_SIZE;
const SK: usize = x_wing::DECAPSULATION_KEY_SIZE;
const CT: usize = x_wing::CIPHERTEXT_SIZE;
const SS: usize = 32;
const COINS: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE;

struct XWing;

fn dk(b: &[u8], what: &'static str) -> Result<DecapsulationKey> {
    nextssl_core::check_len(what, b.len(), SK, SK)?;
    let mut a = Zeroizing::new([0u8; SK]);
    a.copy_from_slice(b);
    Ok(DecapsulationKey::from(*a))
}

impl Kem for XWing {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ct: Some(Len::fixed(CT)),
            ss: Some(Len::fixed(SS)),
            seed: Some(Len::fixed(SK)),
            coins: Some(Len::fixed(COINS)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        let k = dk(seed.as_bytes(), "seed")?;
        let pk = k.encapsulation_key().to_bytes();
        Ok((
            PublicKey::from_bytes(pk.as_slice(), Len::fixed(PK))?,
            PrivateKey::from_bytes(seed.as_bytes(), Len::fixed(SK))?,
        ))
    }

    fn encaps_from_coins(
        &self,
        pk: &PublicKey,
        coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        nextssl_core::check_len("pk", pk.len(), PK, PK)?;
        nextssl_core::check_len("coins", coins.len(), COINS, COINS)?;
        let ek = EncapsulationKey::try_from(pk.as_bytes())
            .map_err(|_| Error::InvalidInput("x-wing: invalid public key"))?;
        let r = ml_kem::array::Array::<u8, ml_kem::array::sizes::U64>::try_from(coins.as_bytes())
            .map_err(|_| Error::Backend("x-wing coins"))?;
        let r = Zeroizing::new(r);
        let (ct, ss) = ek.encapsulate_deterministic(&r);
        let ss = Zeroizing::new(ss);
        Ok((
            Ciphertext::from_bytes(ct.as_slice(), Len::fixed(CT))?,
            SharedSecret::from_bytes(ss.as_slice(), Len::fixed(SS))?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        nextssl_core::check_len("ct", ct.len(), CT, CT)?;
        let k = dk(sk.as_bytes(), "sk")?;
        let c = x_wing::Ciphertext::try_from(ct.as_bytes())
            .map_err(|_| Error::Backend("x-wing ciphertext"))?;
        let ss = Zeroizing::new(k.decapsulate(&c));
        SharedSecret::from_bytes(ss.as_slice(), Len::fixed(SS))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(XWing))
}

#[cfg(test)]
mod kat_vectors {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn draft_vectors() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let k = new(&Params::new()).unwrap();
        let v = doc["vectors"].as_array().unwrap();
        assert!(v.len() >= 3);
        for t in v {
            let h = |n: &str| unhex(t[n].as_str().unwrap());
            let (pk, sk) = k
                .keygen_from_seed(&Seed::from_bytes(&h("seed_hex"), Len::fixed(SK)).unwrap())
                .unwrap();
            assert_eq!(pk.as_bytes(), &h("pk_hex")[..], "{}", t["id"]);
            let (ct, ss) = k
                .encaps_from_coins(
                    &pk,
                    &Seed::from_bytes(&h("coins_hex"), Len::fixed(COINS)).unwrap(),
                )
                .unwrap();
            assert_eq!(ct.as_bytes(), &h("ct_hex")[..], "{}", t["id"]);
            assert_eq!(ss.as_bytes(), &h("ss_hex")[..], "{}", t["id"]);
            assert_eq!(k.decaps(&sk, &ct).unwrap().as_bytes(), &h("ss_hex")[..]);
        }
    }

    #[test]
    fn refuses_bad_lengths() {
        let k = new(&Params::new()).unwrap();
        assert!(k
            .keygen_from_seed(&Seed::from_bytes(&[1u8; 31], Len::fixed(31)).unwrap())
            .is_err());
        let (pk, sk) = k
            .keygen_from_seed(&Seed::from_bytes(&[1u8; SK], Len::fixed(SK)).unwrap())
            .unwrap();
        assert!(k
            .encaps_from_coins(&pk, &Seed::from_bytes(&[2u8; 63], Len::fixed(63)).unwrap())
            .is_err());
        assert!(k
            .decaps(
                &sk,
                &Ciphertext::from_bytes(&[0u8; CT - 1], Len::fixed(CT - 1)).unwrap()
            )
            .is_err());
    }
}
