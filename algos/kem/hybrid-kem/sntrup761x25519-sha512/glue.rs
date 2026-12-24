//! Hybrid KEM sntrup761x25519-sha512 (OpenSSH key exchange, draft-ietf-sshm-ntruprime-ssh): Streamlined NTRU Prime 761
//! and X25519, K = SHA-512(K_sntrup || K_x25519), as OpenSSH kexsntrup761x25519.c. Glue only: the halves are the
//! existing `sntrup761` (OpenSSH's sntrup761.c via liboqs) and `x25519-s2n` adapters; the combiner is one SHA-512 call
//! (RustCrypto sha2).
//!
//! pk = sntrup761 pk (1158) || X25519 pk (32) (the client's C_INIT); sk = sntrup761 sk (1763) || X25519 scalar (32);
//! ct = sntrup761 ct (1039) || ephemeral X25519 pk (32) (the server's S_REPLY); ss = SHA-512(sntrup761 ss || X25519
//! secret) (64), the value OpenSSH then encodes as an SSH string. sntrup761 has no deterministic keygen or
//! encapsulation, so neither has this KEM (`seed = 0`, `coins = 0`): randomness comes only from the caller's
//! EntropySource. An invalid X25519 point or an all-zero X25519 secret is an explicit error (OpenSSH rejects it too);
//! the sntrup761 half keeps its implicit rejection.

use nextssl_core::{
    Ciphertext, EntropySource, Error, Kem, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed,
    SharedSecret, Sizes, Zeroize,
};

const PQ_PK: usize = 1158;
const PQ_SK: usize = 1763;
const PQ_CT: usize = 1039;
const EC_PK: usize = 32;
const EC_SK: usize = 32;

const PK: usize = PQ_PK + EC_PK;
const SK: usize = PQ_SK + EC_SK;
const CT: usize = PQ_CT + EC_PK;
const SS: usize = 64;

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

fn join(a: &[u8], b: &[u8]) -> nextssl_core::Zeroizing<Vec<u8>> {
    let mut v = nextssl_core::Zeroizing::new(Vec::with_capacity(a.len() + b.len()));
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

/// OpenSSH: K = SHA-512(K_sntrup || K_x25519); the digest copy is wiped.
fn combine(pq: &[u8], ec: &[u8]) -> Result<SharedSecret> {
    use sha2::Digest;
    let mut h = sha2::Sha512::new();
    h.update(pq);
    h.update(ec);
    let mut out = h.finalize();
    let r = SharedSecret::from_bytes(out.as_slice(), Len::fixed(SS));
    out.as_mut_slice().zeroize();
    r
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
            seed: Some(Len::fixed(0)),
            coins: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let (pk_pq, sk_pq) = self.pq.keygen(rng)?;
        let (pk_ec, sk_ec) = self.ec.keypair(rng)?;
        Ok((
            PublicKey::from_bytes(&join(pk_pq.as_bytes(), pk_ec.as_bytes()), Len::fixed(PK))?,
            PrivateKey::from_bytes(&join(sk_pq.as_bytes(), sk_ec.as_bytes()), Len::fixed(SK))?,
        ))
    }

    fn encaps_from_coins(
        &self,
        _pk: &PublicKey,
        _coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        Err(Error::Unsupported)
    }

    fn encaps(
        &self,
        pk: &PublicKey,
        rng: &mut dyn EntropySource,
    ) -> Result<(Ciphertext, SharedSecret)> {
        exact("pk", pk.len(), PK)?;
        let (pk_pq, pk_ec) = pk.as_bytes().split_at(PQ_PK);
        let (ct_pq, ss_pq) = self
            .pq
            .encaps(&PublicKey::from_bytes(pk_pq, Len::fixed(PQ_PK))?, rng)?;
        let (eph_pk, eph_sk) = self.ec.keypair(rng)?;
        let ss_ec = self
            .ec
            .agree(&eph_sk, &PublicKey::from_bytes(pk_ec, Len::fixed(EC_PK))?)?;
        Ok((
            Ciphertext::from_bytes(&join(ct_pq.as_bytes(), eph_pk.as_bytes()), Len::fixed(CT))?,
            combine(ss_pq.as_bytes(), ss_ec.as_bytes())?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        exact("sk", sk.len(), SK)?;
        exact("ct", ct.len(), CT)?;
        let (sk_pq, sk_ec) = sk.as_bytes().split_at(PQ_SK);
        let (ct_pq, ct_ec) = ct.as_bytes().split_at(PQ_CT);
        let ss_pq = self.pq.decaps(
            &PrivateKey::from_bytes(sk_pq, Len::fixed(PQ_SK))?,
            &Ciphertext::from_bytes(ct_pq, Len::fixed(PQ_CT))?,
        )?;
        let ss_ec = self.ec.agree(
            &PrivateKey::from_bytes(sk_ec, Len::fixed(EC_SK))?,
            &PublicKey::from_bytes(ct_ec, Len::fixed(EC_PK))?,
        )?;
        combine(ss_pq.as_bytes(), ss_ec.as_bytes())
    }
}

/// Registry constructor. sntrup761x25519-sha512 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(Hybrid {
        pq: nextssl_algo_sntrup761::new(&Params::new())?,
        ec: nextssl_algo_x25519_s2n::new(&Params::new())?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    use serde_json::Value as J;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn rng() -> FixedEntropy {
        FixedEntropy::new(
            &(0..(1u64 << 20))
                .map(|i| {
                    let x = (i + 7).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    let x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    let x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    (x ^ (x >> 31)) as u8
                })
                .collect::<Vec<u8>>(),
        )
    }

    #[test]
    fn kat_decapsulation() {
        let k = new(&Params::new()).unwrap();
        let j: J = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let vs = j["vectors"].as_array().unwrap();
        assert!(!vs.is_empty());
        for v in vs {
            let h = |f: &str| unhex(v[f].as_str().unwrap());
            let sk = PrivateKey::from_bytes(&h("sk_hex"), Len::fixed(SK)).unwrap();
            let ct = Ciphertext::from_bytes(&h("ct_hex"), Len::fixed(CT)).unwrap();
            assert_eq!(
                k.decaps(&sk, &ct).unwrap().as_bytes(),
                &h("ss_hex")[..],
                "{}",
                v["id"]
            );
            assert_eq!(h("pk_hex").len(), PK);
        }
    }

    #[test]
    fn round_trip_and_bad_inputs() {
        let k = new(&Params::new()).unwrap();
        let mut r = rng();
        let (pk, sk) = k.keygen(&mut r).unwrap();
        let (ct, ss) = k.encaps(&pk, &mut r).unwrap();
        assert_eq!(ss.len(), SS);
        assert_eq!(k.decaps(&sk, &ct).unwrap(), ss);
        // an all-zero X25519 secret (low-order point) is an explicit error
        let mut bad = ct.as_bytes().to_vec();
        bad[PQ_CT..].fill(0);
        let bad = Ciphertext::from_vec(bad, Len::fixed(CT)).unwrap();
        assert!(k.decaps(&sk, &bad).is_err());
        let short = Ciphertext::from_vec(vec![0; CT - 1], Len::fixed(CT - 1)).unwrap();
        assert!(matches!(
            k.decaps(&sk, &short),
            Err(Error::InvalidLength { .. })
        ));
        assert_eq!(k.sizes().seed, Some(Len::fixed(0)));
    }
}
