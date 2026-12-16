//! Hybrid KEM SecP384r1MLKEM1024 (draft-ietf-tls-ecdhe-mlkem, TLS group 0x11ED): P-384 ECDH || ML-KEM-1024, secure while
//! either half holds. Glue only: the halves are the existing `ml-kem-1024-native` (ML-KEM-1024, FIPS 203) and `ecdh-p384-graviola` (P-384 ECDH)
//! adapters; this crate only splits and concatenates their bytes, as the draft defines and as OpenSSL 3.5
//! (providers/implementations/kem/mlx_kem.c) and rustls 0.23 (src/crypto/aws_lc_rs/pq/hybrid.rs) do.
//!
//! Encodings (P-384 ECDH first, as the draft and OpenSSL's raw "pub"/"priv" key parameters):
//! pk = uncompressed point (97) || ML-KEM-1024 ek (1568); sk = P-384 scalar (48) || ML-KEM-1024 dk (3168); ct = ephemeral uncompressed point (97) || ML-KEM-1024 ct (1568);
//! ss = P-384 ECDH secret (48) || ML-KEM-1024 ss (32). seed = P-384 ECDH seed (48) || d||z (64) (each half's own keygen seed); coins = ephemeral seed (48) ||
//! m (32) (the ML-KEM-1024 coins and the seed of the ephemeral P-384 ECDH key pair). An invalid P-384 ECDH point or an
//! all-zero P-384 ECDH secret is an explicit error (the ecdh-p384-graviola adapter's checks); the ML-KEM-1024 half keeps its implicit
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
const EC_PK: usize = 97;
const EC_SK: usize = 48;
const EC_SS: usize = 48;
const EC_SEED: usize = 48;
/// The ML-KEM-1024 half comes first in every encoding.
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

/// Registry constructor. secp384r1-mlkem1024 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(Hybrid {
        pq: nextssl_algo_ml_kem_1024_native::new(&Params::new())?,
        ec: nextssl_algo_ecdh_p384_graviola::new(&Params::new())?,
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
    fn any() -> Len {
        Len::range(0, usize::MAX)
    }

    #[test]
    fn sizes_match_metadata() {
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.pk, Some(Len::fixed(PK)));
        assert_eq!(s.ct, Some(Len::fixed(CT)));
        assert_eq!(s.ss, Some(Len::fixed(SS)));
    }

    /// Round trip, and every half is exactly what the component adapter gives for the same seed and coins.
    #[test]
    fn halves_are_the_components() {
        let k = new(&Params::new()).unwrap();
        let (pq, ec) = (
            nextssl_algo_ml_kem_1024_native::new(&Params::new()).unwrap(),
            nextssl_algo_ecdh_p384_graviola::new(&Params::new()).unwrap(),
        );
        let seed: Vec<u8> = (0..SEED as u32).map(|i| (i * 7 + 3) as u8).collect();
        let coins: Vec<u8> = (0..COINS as u32).map(|i| (i * 13 + 5) as u8).collect();
        let (pk, sk) = k
            .keygen_from_seed(&Seed::from_bytes(&seed, any()).unwrap())
            .unwrap();
        let (ct, ss) = k
            .encaps_from_coins(&pk, &Seed::from_bytes(&coins, any()).unwrap())
            .unwrap();
        assert_eq!(k.decaps(&sk, &ct).unwrap().as_bytes(), ss.as_bytes());

        let (s_pq, s_ec) = split(&seed, PQ_SEED, EC_SEED);
        let (pk_pq, _) = pq
            .keygen_from_seed(&Seed::from_bytes(s_pq, any()).unwrap())
            .unwrap();
        let (pk_ec, sk_ec) = ec
            .keypair_from_seed(&Seed::from_bytes(s_ec, any()).unwrap())
            .unwrap();
        assert_eq!(pk.as_bytes(), &join(pk_pq.as_bytes(), pk_ec.as_bytes())[..]);
        let (c_pq, c_ec) = split(&coins, PQ_COINS, EC_SEED);
        let (ct_pq, ss_pq) = pq
            .encaps_from_coins(&pk_pq, &Seed::from_bytes(c_pq, any()).unwrap())
            .unwrap();
        let (eph_pk, _) = ec
            .keypair_from_seed(&Seed::from_bytes(c_ec, any()).unwrap())
            .unwrap();
        assert_eq!(
            ct.as_bytes(),
            &join(ct_pq.as_bytes(), eph_pk.as_bytes())[..]
        );
        let ss_ec = ec.agree(&sk_ec, &eph_pk).unwrap();
        assert_eq!(ss.as_bytes(), &join(ss_pq.as_bytes(), ss_ec.as_bytes())[..]);
    }

    #[test]
    fn random_round_trips() {
        let k = new(&Params::new()).unwrap();
        let bytes: Vec<u8> = (0..4 * (SEED + COINS) as u32)
            .map(|i| (i * 89 + 7) as u8)
            .collect();
        let mut r = FixedEntropy::new(&bytes);
        for _ in 0..4 {
            let (pk, sk) = k.keygen(&mut r).unwrap();
            let (ct, ss) = k.encaps(&pk, &mut r).unwrap();
            assert_eq!(k.decaps(&sk, &ct).unwrap().as_bytes(), ss.as_bytes());
        }
    }

    #[test]
    fn rejects_bad_lengths_and_bad_classical_half() {
        let k = new(&Params::new()).unwrap();
        let seed = vec![9u8; SEED];
        let (pk, sk) = k
            .keygen_from_seed(&Seed::from_bytes(&seed, any()).unwrap())
            .unwrap();
        assert!(k
            .keygen_from_seed(&Seed::from_bytes(&seed[1..], any()).unwrap())
            .is_err());
        assert!(k
            .encaps_from_coins(&pk, &Seed::from_bytes(&[1u8; COINS - 1], any()).unwrap())
            .is_err());
        let short = PublicKey::from_bytes(&pk.as_bytes()[1..], any()).unwrap();
        assert!(k
            .encaps_from_coins(&short, &Seed::from_bytes(&[1u8; COINS], any()).unwrap())
            .is_err());
        assert!(k
            .decaps(&sk, &Ciphertext::from_bytes(&[0u8; CT - 1], any()).unwrap())
            .is_err());
        // a classical half that is not a valid point / gives an all-zero secret: explicit error, never a secret
        let (ct, _) = k
            .encaps_from_coins(&pk, &Seed::from_bytes(&[1u8; COINS], any()).unwrap())
            .unwrap();
        let mut bad = ct.as_bytes().to_vec();
        let ec_at = if PQ_FIRST { PQ_CT } else { 0 };
        bad[ec_at..ec_at + EC_PK].fill(0);
        assert!(k
            .decaps(&sk, &Ciphertext::from_bytes(&bad, any()).unwrap())
            .is_err());
    }

    /// Differential against OpenSSL 3.5.6 libcrypto (kat/openssl.json, made by tools/hybrid_kem_openssl.py): OpenSSL's
    /// encapsulations (to its own key pairs and to ours) decapsulate here to OpenSSL's secret, and our encapsulations
    /// to OpenSSL's key pairs gave OpenSSL our secret.
    #[test]
    fn openssl_vectors() {
        let doc: J = serde_json::from_str(include_str!("kat/openssl.json")).unwrap();
        let k = new(&Params::new()).unwrap();
        let mut n: usize = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let h = |key: &str| unhex(v[key].as_str().unwrap());
            let sk = PrivateKey::from_bytes(&h("sk_hex"), any()).unwrap();
            let ct = Ciphertext::from_bytes(&h("ct_hex"), any()).unwrap();
            assert_eq!(
                k.decaps(&sk, &ct).unwrap().as_bytes(),
                &h("ss_hex")[..],
                "vector {n}"
            );
            n += 1;
        }
        assert!(n >= 8, "vector count {n}");
        // the other direction: our encapsulations to OpenSSL's key pairs, decapsulated by OpenSSL
        let mut m = 0;
        for v in doc["ours_to_openssl"].as_array().unwrap() {
            let h = |key: &str| unhex(v[key].as_str().unwrap());
            let pk = PublicKey::from_bytes(&h("pk_hex"), any()).unwrap();
            let (ct, ss) = k
                .encaps_from_coins(&pk, &Seed::from_bytes(&h("coins_hex"), any()).unwrap())
                .unwrap();
            assert_eq!(ct.as_bytes(), &h("ct_hex")[..]);
            assert_eq!(
                ss.as_bytes(),
                &h("openssl_ss_hex")[..],
                "OpenSSL decapsulated another secret"
            );
            m += 1;
        }
        assert!(m >= 8, "ours_to_openssl count {m}");
    }

    /// Writes our key pairs and encapsulations for tools/hybrid_kem_openssl.py (which has OpenSSL decapsulate
    /// them): `NEXTSSL_HYBRID_DUMP=<file> cargo test -p <crate> -- --ignored dump_ours`.
    #[test]
    #[ignore = "helper for tools/hybrid_kem_openssl.py, needs NEXTSSL_HYBRID_DUMP"]
    fn dump_ours() {
        let path = std::env::var("NEXTSSL_HYBRID_DUMP").expect("NEXTSSL_HYBRID_DUMP");
        let k = new(&Params::new()).unwrap();
        let hx = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let mut rows = Vec::new();
        for i in 0..8u32 {
            let seed: Vec<u8> = (0..SEED as u32)
                .map(|j| (j * 31 + i * 101 + 1) as u8)
                .collect();
            let coins: Vec<u8> = (0..COINS as u32)
                .map(|j| (j * 17 + i * 59 + 2) as u8)
                .collect();
            let (pk, sk) = k
                .keygen_from_seed(&Seed::from_bytes(&seed, any()).unwrap())
                .unwrap();
            let (ct, ss) = k
                .encaps_from_coins(&pk, &Seed::from_bytes(&coins, any()).unwrap())
                .unwrap();
            rows.push(serde_json::json!({"seed_hex": hx(&seed), "coins_hex": hx(&coins), "pk_hex": hx(pk.as_bytes()),
                "sk_hex": hx(sk.as_bytes()), "ct_hex": hx(ct.as_bytes()), "ss_hex": hx(ss.as_bytes())}));
        }
        std::fs::write(path, serde_json::to_string_pretty(&rows).unwrap()).unwrap();
    }

    /// For tools/hybrid_kem_openssl.py: encapsulates to the public keys in `NEXTSSL_HYBRID_PKS` (OpenSSL's) with
    /// fixed coins and writes `NEXTSSL_HYBRID_ENCAPS_OUT`; OpenSSL then decapsulates with its own private keys.
    #[test]
    #[ignore = "helper for tools/hybrid_kem_openssl.py, needs NEXTSSL_HYBRID_PKS"]
    fn encaps_to_given() {
        let inp = std::env::var("NEXTSSL_HYBRID_PKS").expect("NEXTSSL_HYBRID_PKS");
        let out = std::env::var("NEXTSSL_HYBRID_ENCAPS_OUT").expect("NEXTSSL_HYBRID_ENCAPS_OUT");
        let pks: Vec<String> =
            serde_json::from_str(&std::fs::read_to_string(inp).unwrap()).unwrap();
        let k = new(&Params::new()).unwrap();
        let hx = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let mut rows = Vec::new();
        for (i, pk) in pks.iter().enumerate() {
            let coins: Vec<u8> = (0..COINS).map(|j| (j * 23 + i * 71 + 9) as u8).collect();
            let pk = PublicKey::from_bytes(&unhex(pk), any()).unwrap();
            let (ct, ss) = k
                .encaps_from_coins(&pk, &Seed::from_bytes(&coins, any()).unwrap())
                .unwrap();
            rows.push(
                serde_json::json!({"pk_hex": hx(pk.as_bytes()), "coins_hex": hx(&coins),
                "ct_hex": hx(ct.as_bytes()), "ss_hex": hx(ss.as_bytes())}),
            );
        }
        std::fs::write(out, serde_json::to_string_pretty(&rows).unwrap()).unwrap();
    }
}
