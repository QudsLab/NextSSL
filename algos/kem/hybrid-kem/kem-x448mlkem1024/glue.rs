//! Hybrid KEM X448MLKEM1024 (OpenSSL 3.5): ML-KEM-1024 || X448, secure while
//! either half holds. Glue only: the halves are the existing `ml-kem-1024-native` (ML-KEM-1024, FIPS 203) and `x448` (X448)
//! adapters; this crate only splits and concatenates their bytes, as OpenSSL 3.5
//! (providers/implementations/kem/mlx_kem.c) and rustls 0.23 (src/crypto/aws_lc_rs/pq/hybrid.rs) do.
//!
//! Encodings (ML-KEM-1024 first, as OpenSSL's raw "pub"/"priv" key parameters):
//! pk = ML-KEM-1024 ek (1568) || u coordinate (56); sk = ML-KEM-1024 dk (3168) || X448 scalar (56); ct = ML-KEM-1024 ct (1568) || ephemeral u coordinate (56);
//! ss = ML-KEM-1024 ss (32) || X448 secret (56). seed = d||z (64) || X448 seed (56) (each half's own keygen seed); coins = m (32) ||
//! ephemeral seed (56) (the ML-KEM-1024 coins and the seed of the ephemeral X448 key pair). A low-order X448 point or an
//! all-zero X448 secret is an explicit error (the x448 adapter's checks); the ML-KEM-1024 half keeps its implicit
//! rejection.

use nextssl_core::{
    Ciphertext, Error, Kem, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret,
    Sizes, Zeroizing,
};

const PQ_PK: usize = 1568;
const PQ_SK: usize = 3168;
const PQ_CT: usize = 1568;
const PQ_SS: usize = 32;
const PQ_SEED: usize = 64;
const PQ_COINS: usize = 32;
const EC_PK: usize = 56;
const EC_SK: usize = 56;
const EC_SS: usize = 56;
const EC_SEED: usize = 56;
/// The ML-KEM-1024 half comes first in every encoding.
const PQ_FIRST: bool = true;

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

/// Registry constructor. kem-x448mlkem1024 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(Hybrid {
        pq: nextssl_algo_ml_kem_1024_native::new(&Params::new())?,
        ec: nextssl_algo_x448::new(&Params::new())?,
    }))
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
            let k = new(&Params::new()).unwrap();
            let (pk, sk) = k
                .keygen_from_seed(&Seed::from_bytes(&h("seed"), Len::fixed(SEED)).unwrap())
                .unwrap();
            assert_eq!(pk.as_bytes(), h("pk"));
            let ss = k
                .decaps(
                    &sk,
                    &Ciphertext::from_bytes(&h("ct"), Len::fixed(CT)).unwrap(),
                )
                .unwrap();
            assert_eq!(ss.as_bytes(), h("ss"));
            let (ct, ss) = k
                .encaps_from_coins(
                    &pk,
                    &Seed::from_bytes(&[9; COINS], Len::fixed(COINS)).unwrap(),
                )
                .unwrap();
            assert_eq!(k.decaps(&sk, &ct).unwrap(), ss);
        }
    }
}
