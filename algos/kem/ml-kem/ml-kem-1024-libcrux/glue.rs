//! Adapter: libcrux `libcrux-ml-kem` (FIPS 203) -> nextssl `Kem`, parameter set ML-KEM-1024.
//! Fast variant of `ml-kem-1024` with the same encodings.
//!
//! The top-level libcrux functions pick the AVX2 (x86_64) or NEON (aarch64) code at run time and
//! fall back to the portable code (wasm and older CPUs). `seed` is `d || z` (64 bytes), `coins`
//! is `m` (32 bytes), the private key is the FIPS 203 expanded `dk` (3168 bytes). Inputs are
//! checked with libcrux's own validators: the public-key modulus check (encaps) and the
//! decapsulation-key hash check (decaps), each an explicit error.

use libcrux_ml_kem::mlkem1024 as up;
use nextssl_core::{
    Ciphertext, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes,
    Zeroize,
};

const PK: usize = 1568;
const SK: usize = 3168;
const CT: usize = 1568;
const SS: usize = 32;
const SEED: usize = 64;
const COINS: usize = 32;

struct Imp;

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

fn parse_pk(pk: &PublicKey) -> Result<up::MlKem1024PublicKey> {
    exact("pk", pk.len(), PK)?;
    let k =
        up::MlKem1024PublicKey::try_from(pk.as_bytes()).map_err(|_| Error::InvalidInput("pk"))?;
    if !up::validate_public_key(&k) {
        return Err(Error::InvalidInput(
            "ml-kem-1024 public key failed validation",
        ));
    }
    Ok(k)
}

fn parse_sk(sk: &PrivateKey, ct: &up::MlKem1024Ciphertext) -> Result<up::MlKem1024PrivateKey> {
    exact("sk", sk.len(), SK)?;
    // MlKemPrivateKey zeroizes itself on drop.
    let k =
        up::MlKem1024PrivateKey::try_from(sk.as_bytes()).map_err(|_| Error::InvalidInput("sk"))?;
    if !up::validate_private_key(&k, ct) {
        return Err(Error::InvalidInput(
            "ml-kem-1024 private key failed validation",
        ));
    }
    Ok(k)
}

impl Kem for Imp {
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
        let mut s = [0u8; SEED];
        s.copy_from_slice(seed.as_bytes());
        // generate_key_pair takes the array by value and zeroizes its copy.
        let kp = up::generate_key_pair(s);
        s.zeroize();
        Ok((
            PublicKey::from_bytes(kp.pk(), Len::fixed(PK))?,
            PrivateKey::from_bytes(kp.sk(), Len::fixed(SK))?,
        ))
    }

    fn encaps_from_coins(
        &self,
        pk: &PublicKey,
        coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        exact("coins", coins.len(), COINS)?;
        let ek = parse_pk(pk)?;
        let mut m = [0u8; COINS];
        m.copy_from_slice(coins.as_bytes());
        let (ct, mut ss) = up::encapsulate(&ek, m);
        m.zeroize();
        let r = SharedSecret::from_bytes(&ss, Len::fixed(SS));
        ss.zeroize();
        Ok((Ciphertext::from_bytes(ct.as_slice(), Len::fixed(CT))?, r?))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        exact("ct", ct.len(), CT)?;
        let c = up::MlKem1024Ciphertext::try_from(ct.as_bytes())
            .map_err(|_| Error::InvalidInput("ct"))?;
        let dk = parse_sk(sk, &c)?;
        let mut ss = up::decapsulate(&dk, &c);
        let r = SharedSecret::from_bytes(&ss, Len::fixed(SS));
        ss.zeroize();
        r
    }
}

/// Registry constructor. ML-KEM-1024 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(Imp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    use serde_json::Value as J;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hx(v: &J, k: &str) -> Vec<u8> {
        unhex(v[k].as_str().unwrap_or_else(|| panic!("missing {k}")))
    }
    fn kem() -> Box<dyn Kem> {
        new(&Params::new()).unwrap()
    }
    fn pk(b: &[u8]) -> PublicKey {
        PublicKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }
    fn sk(b: &[u8]) -> PrivateKey {
        PrivateKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }
    fn ct(b: &[u8]) -> Ciphertext {
        Ciphertext::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }
    fn seed(b: &[u8]) -> Seed {
        Seed::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn acvp_keygen() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-keygen.json")).unwrap();
        let v = j["vectors"].as_array().unwrap();
        assert_eq!(v.len(), 25);
        for t in v {
            let s = [hx(t, "d"), hx(t, "z")].concat();
            let (p, k) = kem().keygen_from_seed(&seed(&s)).unwrap();
            assert_eq!(p.as_bytes(), hx(t, "ek"), "ek tcId {}", t["tcId"]);
            assert_eq!(k.as_bytes(), hx(t, "dk"), "dk tcId {}", t["tcId"]);
        }
    }

    #[test]
    fn acvp_encapdecap() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-encapdecap.json")).unwrap();
        let (e, d) = (
            j["encapsulation"].as_array().unwrap(),
            j["decapsulation"].as_array().unwrap(),
        );
        assert_eq!((e.len(), d.len()), (25, 10));
        for t in e {
            let (c, k) = kem()
                .encaps_from_coins(&pk(&hx(t, "ek")), &seed(&hx(t, "m")))
                .unwrap();
            assert_eq!(c.as_bytes(), hx(t, "c"), "c tcId {}", t["tcId"]);
            assert_eq!(k.as_bytes(), hx(t, "k"), "k tcId {}", t["tcId"]);
        }
        for t in d {
            let k = kem().decaps(&sk(&hx(t, "dk")), &ct(&hx(t, "c"))).unwrap();
            assert_eq!(k.as_bytes(), hx(t, "k"), "decaps tcId {}", t["tcId"]);
        }
    }

    #[test]
    fn acvp_key_checks() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-encapdecap.json")).unwrap();
        let coins = seed(&[7u8; 32]);
        let eks = j["encapsulationKeyCheck"].as_array().unwrap();
        let dks = j["decapsulationKeyCheck"].as_array().unwrap();
        assert_eq!((eks.len(), dks.len()), (10, 10));
        for t in eks {
            let ok = t["testPassed"].as_bool().unwrap();
            let r = kem().encaps_from_coins(&pk(&hx(t, "ek")), &coins);
            assert_eq!(r.is_ok(), ok, "ek check tcId {}", t["tcId"]);
        }
        for t in dks {
            let ok = t["testPassed"].as_bool().unwrap();
            let r = kem().decaps(&sk(&hx(t, "dk")), &ct(&[0u8; CT]));
            assert_eq!(r.is_ok(), ok, "dk check tcId {}", t["tcId"]);
        }
    }

    #[test]
    fn random_path_roundtrip_and_implicit_rejection() {
        let k = kem();
        let mut rng = FixedEntropy::new(&[[1u8; 64].as_slice(), &[2u8; 32]].concat());
        let (p, s) = k.keygen(&mut rng).unwrap();
        let (c, ss) = k.encaps(&p, &mut rng).unwrap();
        assert_eq!(rng.remaining(), 0);
        assert_eq!(k.decaps(&s, &c).unwrap(), ss);
        let mut bad = c.as_bytes().to_vec();
        bad[0] ^= 1;
        let rej = k.decaps(&s, &ct(&bad)).unwrap();
        assert_ne!(rej, ss);
        assert_eq!(rej.len(), SS);
    }

    #[test]
    fn rejects_bad_lengths() {
        let k = kem();
        let (p, s) = k.keygen_from_seed(&seed(&[0u8; 64])).unwrap();
        let c = ct(&vec![0u8; CT]);
        assert!(matches!(
            k.keygen_from_seed(&seed(&[0u8; 63])),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            k.keygen_from_seed(&seed(&[0u8; 65])),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            k.encaps_from_coins(&p, &seed(&[0u8; 31])),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            k.encaps_from_coins(&p, &seed(&[0u8; 33])),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            k.encaps_from_coins(&pk(&p.as_bytes()[1..]), &seed(&[0; 32])),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            k.decaps(&sk(&s.as_bytes()[1..]), &c),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            k.decaps(&s, &ct(&[0u8; CT - 1])),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            k.decaps(&s, &ct(&[0u8; CT + 1])),
            Err(Error::InvalidLength { .. })
        ));
        // rng with too little entropy surfaces an error, never a short/zero seed.
        let mut dry = FixedEntropy::new(&[0u8; 10]);
        assert!(k.keygen(&mut dry).is_err());
    }

    #[test]
    fn sizes_match_metadata() {
        let s = kem().sizes();
        assert_eq!(s.pk, Some(Len::fixed(PK)));
        assert_eq!(s.sk, Some(Len::fixed(SK)));
        assert_eq!(s.seed, Some(Len::fixed(SEED)));
    }

    /// Differential: equal to the RustCrypto ml-kem-1024 crate on 200 random seeds and coins
    /// (keys, ciphertexts, shared secrets) and on a forged ciphertext (implicit rejection).
    #[test]
    fn equals_ml_kem_1024_crate() {
        let other = nextssl_algo_ml_kem_1024::new(&Params::new()).unwrap();
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    st ^= st << 13;
                    st ^= st >> 7;
                    st ^= st << 17;
                    st as u8
                })
                .collect()
        };
        for _ in 0..200 {
            let s = seed(&rnd(64));
            let (p1, k1) = kem().keygen_from_seed(&s).unwrap();
            let (p2, k2) = other.keygen_from_seed(&s).unwrap();
            assert_eq!(p1.as_bytes(), p2.as_bytes());
            assert_eq!(k1.as_bytes(), k2.as_bytes());
            let m = seed(&rnd(32));
            let (c1, s1) = kem().encaps_from_coins(&p1, &m).unwrap();
            let (c2, s2) = other.encaps_from_coins(&p2, &m).unwrap();
            assert_eq!(c1.as_bytes(), c2.as_bytes());
            assert_eq!(s1.as_bytes(), s2.as_bytes());
            assert_eq!(kem().decaps(&k1, &c1).unwrap().as_bytes(), s1.as_bytes());
            let mut bad = c1.as_bytes().to_vec();
            bad[0] ^= 1;
            assert_eq!(
                kem().decaps(&k1, &ct(&bad)).unwrap().as_bytes(),
                other.decaps(&k2, &ct(&bad)).unwrap().as_bytes()
            );
        }
    }

    #[test]
    fn malformed_keys_are_refused() {
        let (p, k) = kem().keygen_from_seed(&seed(&[5; 64])).unwrap();
        // a coefficient >= q in the public key fails the FIPS 203 modulus check
        let mut bp = p.as_bytes().to_vec();
        bp[0] = 0xff;
        bp[1] = 0xff;
        assert!(kem().encaps_from_coins(&pk(&bp), &seed(&[1; 32])).is_err());
        // a private key whose embedded hash H(ek) does not match fails the hash check
        let mut bk = k.as_bytes().to_vec();
        let i = bk.len() - 40;
        bk[i] ^= 1;
        let (c, _) = kem().encaps_from_coins(&p, &seed(&[1; 32])).unwrap();
        assert!(kem().decaps(&sk(&bk), &c).is_err());
        assert!(kem().decaps(&sk(&bk[1..]), &c).is_err());
    }
}
