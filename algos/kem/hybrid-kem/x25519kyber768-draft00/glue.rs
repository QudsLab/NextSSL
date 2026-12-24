//! Hybrid KEM X25519Kyber768Draft00 (TLS group 0x6399, draft-tls-westerbaan-xyber768d00; the pre-ML-KEM hybrid used
//! by Cloudflare, Chrome and Firefox in 2023-2024): X25519 and Kyber768 (NIST PQC round 3). Glue only: the Kyber768
//! half is libcrux-ml-kem's `kyber768` module (the round-3 variant libcrux keeps for this draft), the X25519 half is
//! the existing `x25519-s2n` adapter; this crate only splits and concatenates.
//!
//! X25519 comes first in every encoding: pk = X25519 pk (32) || Kyber768 pk (1184); sk = X25519 scalar (32) ||
//! Kyber768 sk (2400); ct = ephemeral X25519 pk (32) || Kyber768 ct (1088); ss = X25519 secret (32) || Kyber768 ss (32)
//! (64, no hash; TLS 1.3 feeds it to its key schedule). seed = X25519 seed (32) || Kyber768 d||z (64); coins =
//! ephemeral X25519 seed (32) || Kyber768 m (32) (round 3 hashes m before use, as the reference code). An invalid
//! X25519 point or an all-zero X25519 secret is an explicit error; the Kyber768 half keeps its implicit rejection.

use libcrux_ml_kem::kyber768;
use libcrux_ml_kem::mlkem768::{MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use nextssl_core::{
    Ciphertext, Error, Kem, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret,
    Sizes, Zeroize, Zeroizing,
};

const PQ_PK: usize = 1184;
const PQ_SK: usize = 2400;
const PQ_CT: usize = 1088;
const PQ_SEED: usize = 64;
const PQ_COINS: usize = 32;
const EC_PK: usize = 32;
const EC_SK: usize = 32;
const EC_SEED: usize = 32;

const PK: usize = EC_PK + PQ_PK;
const SK: usize = EC_SK + PQ_SK;
const CT: usize = EC_PK + PQ_CT;
const SS: usize = 64;
const SEED: usize = EC_SEED + PQ_SEED;
const COINS: usize = EC_SEED + PQ_COINS;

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

fn join(a: &[u8], b: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(a.len() + b.len()));
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

/// A fixed-size copy of `b` (length checked by the caller); the caller wipes it after use when it is secret.
fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(b);
    a
}

struct Hybrid {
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
        let (s_ec, s_pq) = seed.as_bytes().split_at(EC_SEED);
        let (pk_ec, sk_ec) = self
            .ec
            .keypair_from_seed(&Seed::from_bytes(s_ec, Len::fixed(EC_SEED))?)?;
        // generate_key_pair takes the randomness by value and wipes its copy.
        let kp = kyber768::generate_key_pair(arr::<PQ_SEED>(s_pq));
        let pk = PublicKey::from_bytes(
            &join(pk_ec.as_bytes(), kp.public_key().as_slice()),
            Len::fixed(PK),
        )?;
        let sk = PrivateKey::from_bytes(
            &join(sk_ec.as_bytes(), kp.private_key().as_slice()),
            Len::fixed(SK),
        )?;
        Ok((pk, sk))
    }

    fn encaps_from_coins(
        &self,
        pk: &PublicKey,
        coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        exact("pk", pk.len(), PK)?;
        exact("coins", coins.len(), COINS)?;
        let (pk_ec, pk_pq) = pk.as_bytes().split_at(EC_PK);
        let (c_ec, c_pq) = coins.as_bytes().split_at(EC_SEED);
        let (eph_pk, eph_sk) = self
            .ec
            .keypair_from_seed(&Seed::from_bytes(c_ec, Len::fixed(EC_SEED))?)?;
        let ss_ec = self
            .ec
            .agree(&eph_sk, &PublicKey::from_bytes(pk_ec, Len::fixed(EC_PK))?)?;
        let pq_pk = MlKem768PublicKey::from(arr::<PQ_PK>(pk_pq));
        let (ct_pq, mut ss_pq) = kyber768::encapsulate(&pq_pk, arr::<PQ_COINS>(c_pq));
        let ss = SharedSecret::from_bytes(&join(ss_ec.as_bytes(), &ss_pq), Len::fixed(SS));
        ss_pq.zeroize();
        Ok((
            Ciphertext::from_bytes(&join(eph_pk.as_bytes(), ct_pq.as_slice()), Len::fixed(CT))?,
            ss?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        exact("sk", sk.len(), SK)?;
        exact("ct", ct.len(), CT)?;
        let (sk_ec, sk_pq) = sk.as_bytes().split_at(EC_SK);
        let (ct_ec, ct_pq) = ct.as_bytes().split_at(EC_PK);
        let ss_ec = self.ec.agree(
            &PrivateKey::from_bytes(sk_ec, Len::fixed(EC_SK))?,
            &PublicKey::from_bytes(ct_ec, Len::fixed(EC_PK))?,
        )?;
        // MlKem768PrivateKey wipes itself when dropped.
        let pq_sk = MlKem768PrivateKey::from(arr::<PQ_SK>(sk_pq));
        let pq_ct = MlKem768Ciphertext::from(arr::<PQ_CT>(ct_pq));
        let mut ss_pq = kyber768::decapsulate(&pq_sk, &pq_ct);
        let ss = SharedSecret::from_bytes(&join(ss_ec.as_bytes(), &ss_pq), Len::fixed(SS));
        ss_pq.zeroize();
        ss
    }
}

/// Registry constructor. x25519kyber768-draft00 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(Hybrid {
        ec: nextssl_algo_x25519_s2n::new(&Params::new())?,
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
        let k = new(&Params::new()).unwrap();
        let s = k.sizes();
        assert_eq!(s.pk, Some(Len::fixed(1216)));
        assert_eq!(s.ct, Some(Len::fixed(1120)));
        assert_eq!(s.ss, Some(Len::fixed(64)));
    }

    /// Official NIST round-3 Kyber768 KAT (seeds rebuilt from the KAT DRBG) + OpenSSL X25519.
    #[test]
    fn kat_vectors() {
        let k = new(&Params::new()).unwrap();
        let j: J = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let vs = j["vectors"].as_array().unwrap();
        assert!(!vs.is_empty());
        for v in vs {
            let h = |f: &str| unhex(v[f].as_str().unwrap());
            let (pk, sk) = k
                .keygen_from_seed(&Seed::from_bytes(&h("seed_hex"), Len::fixed(SEED)).unwrap())
                .unwrap();
            assert_eq!(pk.as_bytes(), &h("pk_hex")[..], "{} pk", v["id"]);
            assert_eq!(sk.as_bytes(), &h("sk_hex")[..], "{} sk", v["id"]);
            let (ct, ss) = k
                .encaps_from_coins(
                    &pk,
                    &Seed::from_bytes(&h("coins_hex"), Len::fixed(COINS)).unwrap(),
                )
                .unwrap();
            assert_eq!(ct.as_bytes(), &h("ct_hex")[..], "{} ct", v["id"]);
            assert_eq!(ss.as_bytes(), &h("ss_hex")[..], "{} ss", v["id"]);
            assert_eq!(k.decaps(&sk, &ct).unwrap(), ss);
        }
    }

    #[test]
    fn bad_inputs() {
        let k = new(&Params::new()).unwrap();
        let (pk, sk) = k
            .keygen_from_seed(&Seed::from_bytes(&[7u8; SEED], Len::fixed(SEED)).unwrap())
            .unwrap();
        let (ct, _) = k
            .encaps_from_coins(
                &pk,
                &Seed::from_bytes(&[9u8; COINS], Len::fixed(COINS)).unwrap(),
            )
            .unwrap();
        // an all-zero X25519 secret (low-order point) is an explicit error
        let mut bad = ct.as_bytes().to_vec();
        bad[..EC_PK].fill(0);
        let bad = Ciphertext::from_vec(bad, Len::fixed(CT)).unwrap();
        assert!(k.decaps(&sk, &bad).is_err());
        let short = Ciphertext::from_vec(vec![0; CT - 1], Len::fixed(CT - 1)).unwrap();
        assert!(matches!(
            k.decaps(&sk, &short),
            Err(Error::InvalidLength { .. })
        ));
        assert!(k
            .keygen_from_seed(&Seed::from_bytes(&[1u8; SEED - 1], Len::fixed(SEED - 1)).unwrap())
            .is_err());
    }
}
