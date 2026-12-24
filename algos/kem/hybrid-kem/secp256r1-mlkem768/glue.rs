//! Hybrid KEM SecP256r1MLKEM768 (draft-ietf-tls-ecdhe-mlkem, TLS group 0x11EB): P-256 ECDH || ML-KEM-768, secure while
//! either half holds. Glue only: the halves are the existing `ml-kem-768-native` (ML-KEM-768, FIPS 203) and `ecdh-p256-graviola` (P-256 ECDH)
//! adapters; this crate only splits and concatenates their bytes, as the draft defines and as OpenSSL 3.5
//! (providers/implementations/kem/mlx_kem.c) and rustls 0.23 (src/crypto/aws_lc_rs/pq/hybrid.rs) do.
//!
//! Encodings (P-256 ECDH first, as the draft and OpenSSL's raw "pub"/"priv" key parameters):
//! pk = uncompressed point (65) || ML-KEM-768 ek (1184); sk = P-256 scalar (32) || ML-KEM-768 dk (2400); ct = ephemeral uncompressed point (65) || ML-KEM-768 ct (1088);
//! ss = P-256 ECDH secret (32) || ML-KEM-768 ss (32). seed = P-256 ECDH seed (32) || d||z (64) (each half's own keygen seed); coins = ephemeral seed (32) ||
//! m (32) (the ML-KEM-768 coins and the seed of the ephemeral P-256 ECDH key pair). An invalid P-256 ECDH point or an
//! all-zero P-256 ECDH secret is an explicit error (the ecdh-p256-graviola adapter's checks); the ML-KEM-768 half keeps its implicit
//! rejection.

use nextssl_core::{
    Ciphertext, Error, Kem, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret,
    Sizes, Zeroizing,
};

const PQ_PK: usize = 1184;
const PQ_SK: usize = 2400;
const PQ_CT: usize = 1088;
const PQ_SS: usize = 32;
const PQ_SEED: usize = 64;
const PQ_COINS: usize = 32;
const EC_PK: usize = 65;
const EC_SK: usize = 32;
const EC_SS: usize = 32;
const EC_SEED: usize = 32;
/// The ML-KEM-768 half comes first in every encoding.
const PQ_FIRST: bool = false;

const PK: usize = PQ_PK + EC_PK;
const SK: usize = PQ_SK + EC_SK;
const CT: usize = PQ_CT + EC_PK;
const SS: usize = PQ_SS + EC_SS;
const SEED: usize = PQ_SEED + EC_SEED;
const COINS: usize = PQ_COINS + EC_SEED;

/// Splits `b` into its (pq, ec) parts of lengths (`pq`, `ec`), in encoding order.
fn split(b: &[u8], pq: usize, ec: usize) -> (&[u8], &[u8]) {
    debug_assert_eq!(b.len(), pq + ec);
    if PQ_FIRST {
        (&b[..pq], &b[pq..])
    } else {
        (&b[ec..], &b[..ec])
    }
}

/// `pq || ec` or `ec || pq`, in encoding order, in a buffer that is wiped when dropped.
fn join(pq: &[u8], ec: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(pq.len() + ec.len()));
    let (a, b) = if PQ_FIRST { (pq, ec) } else { (ec, pq) };
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

fn exact(what: &'static str, got: usize, n: usize) -> Result<()> {
    if got != n {
        return Err(Error::InvalidLength {
            what,
            got,
            min: n,
            max: n,
        });
    }
    Ok(())
}

struct Hybrid {
    pq: Box<dyn Kem>,
    ec: Box<dyn Kex>,
}

impl Kem for Hybrid {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ct: Some(Len::fixed(CT)),
            ss: Some(Len::fixed(SS)),
            seed: Some(Len::fixed(SEED)),
            coins: Some(Len::fixed(COINS)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        exact("seed", seed.len(), SEED)?;
        let (s_pq, s_ec) = split(seed.as_bytes(), PQ_SEED, EC_SEED);
        let (pk_pq, sk_pq) = self
            .pq
            .keygen_from_seed(&Seed::from_bytes(s_pq, Len::fixed(PQ_SEED))?)?;
        let (pk_ec, sk_ec) = self
            .ec
            .keypair_from_seed(&Seed::from_bytes(s_ec, Len::fixed(EC_SEED))?)?;
        Ok((
            PublicKey::from_bytes(&join(pk_pq.as_bytes(), pk_ec.as_bytes()), Len::fixed(PK))?,
            PrivateKey::from_bytes(&join(sk_pq.as_bytes(), sk_ec.as_bytes()), Len::fixed(SK))?,
        ))
    }

    fn encaps_from_coins(
        &self,
        pk: &PublicKey,
        coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        exact("pk", pk.len(), PK)?;
        exact("coins", coins.len(), COINS)?;
        let (pk_pq, pk_ec) = split(pk.as_bytes(), PQ_PK, EC_PK);
        let (c_pq, c_ec) = split(coins.as_bytes(), PQ_COINS, EC_SEED);
        let (ct_pq, ss_pq) = self.pq.encaps_from_coins(
            &PublicKey::from_bytes(pk_pq, Len::fixed(PQ_PK))?,
            &Seed::from_bytes(c_pq, Len::fixed(PQ_COINS))?,
        )?;
        // The ephemeral key pair of the classical half; its public key is the classical half of ct.
        let (eph_pk, eph_sk) = self
            .ec
            .keypair_from_seed(&Seed::from_bytes(c_ec, Len::fixed(EC_SEED))?)?;
        let ss_ec = self
            .ec
            .agree(&eph_sk, &PublicKey::from_bytes(pk_ec, Len::fixed(EC_PK))?)?;
        Ok((
            Ciphertext::from_bytes(&join(ct_pq.as_bytes(), eph_pk.as_bytes()), Len::fixed(CT))?,
            SharedSecret::from_bytes(&join(ss_pq.as_bytes(), ss_ec.as_bytes()), Len::fixed(SS))?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        exact("sk", sk.len(), SK)?;
        exact("ct", ct.len(), CT)?;
        let (sk_pq, sk_ec) = split(sk.as_bytes(), PQ_SK, EC_SK);
        let (ct_pq, ct_ec) = split(ct.as_bytes(), PQ_CT, EC_PK);
        let ss_pq = self.pq.decaps(
            &PrivateKey::from_bytes(sk_pq, Len::fixed(PQ_SK))?,
            &Ciphertext::from_bytes(ct_pq, Len::fixed(PQ_CT))?,
        )?;
        let ss_ec = self.ec.agree(
            &PrivateKey::from_bytes(sk_ec, Len::fixed(EC_SK))?,
            &PublicKey::from_bytes(ct_ec, Len::fixed(EC_PK))?,
        )?;
        SharedSecret::from_bytes(&join(ss_pq.as_bytes(), ss_ec.as_bytes()), Len::fixed(SS))
    }
}

/// Registry constructor. secp256r1-mlkem768 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(Hybrid {
        pq: nextssl_algo_ml_kem_768_native::new(&Params::new())?,
        ec: nextssl_algo_ecdh_p256_graviola::new(&Params::new())?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as J;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn sizes_match_metadata() {
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(
            (s.pk, s.sk, s.ct, s.ss),
            (
                Some(Len::fixed(PK)),
                Some(Len::fixed(SK)),
                Some(Len::fixed(CT)),
                Some(Len::fixed(SS))
            )
        );
    }

    /// Differential vs OpenSSL 4.0.3 (Python cryptography 50): our keygen from the same seeds gives OpenSSL's public
    /// keys, and we decapsulate OpenSSL's encapsulations to the same secret.
    #[test]
    fn openssl_vectors() {
        let doc: J = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let k = new(&Params::new()).unwrap();
        let v = doc["vectors"].as_array().unwrap();
        assert!(v.len() >= 8);
        for t in v {
            let h = |n: &str| unhex(t[n].as_str().unwrap());
            let (pk, sk) = k
                .keygen_from_seed(&Seed::from_bytes(&h("seed_hex"), Len::fixed(SEED)).unwrap())
                .unwrap();
            assert_eq!(pk.as_bytes(), &h("pk_hex")[..], "{}", t["id"]);
            let ss = k
                .decaps(
                    &sk,
                    &Ciphertext::from_bytes(&h("ct_hex"), Len::fixed(CT)).unwrap(),
                )
                .unwrap();
            assert_eq!(ss.as_bytes(), &h("ss_hex")[..], "{}", t["id"]);
        }
    }

    #[test]
    fn round_trip_and_bad_lengths() {
        let k = new(&Params::new()).unwrap();
        let seed: Vec<u8> = (0..SEED as u32).map(|i| (i * 7 + 3) as u8).collect();
        let coins: Vec<u8> = (0..COINS as u32).map(|i| (i * 13 + 5) as u8).collect();
        let (pk, sk) = k
            .keygen_from_seed(&Seed::from_bytes(&seed, Len::fixed(SEED)).unwrap())
            .unwrap();
        let (ct, ss) = k
            .encaps_from_coins(&pk, &Seed::from_bytes(&coins, Len::fixed(COINS)).unwrap())
            .unwrap();
        assert_eq!(k.decaps(&sk, &ct).unwrap().as_bytes(), ss.as_bytes());
        assert!(k
            .keygen_from_seed(&Seed::from_bytes(&seed[1..], Len::fixed(SEED - 1)).unwrap())
            .is_err());
        assert!(k
            .decaps(
                &sk,
                &Ciphertext::from_bytes(&ct.as_bytes()[1..], Len::fixed(CT - 1)).unwrap()
            )
            .is_err());
        // an invalid classical point is an explicit error
        let mut bad = ct.as_bytes().to_vec();
        bad[0] = 5;
        assert!(k
            .decaps(&sk, &Ciphertext::from_bytes(&bad, Len::fixed(CT)).unwrap())
            .is_err());
    }
}
