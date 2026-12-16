//! Adapter: mlkem-native (FIPS 203, x86_64 AVX2 backends; symbols `nextssl__ml_kem_1024_native__*`) -> nextssl `Kem`,
//! parameter set ML-KEM-1024. Fast variant of `ml-kem-1024` with the same encodings.
//!
//! Used on CPUs with AVX2 and BMI2; on other x86_64 CPUs the ml-kem-1024 crate does the work, on other targets the
//! ml-kem-1024-libcrux crate. `seed` is `d || z` (64 bytes), `coins` is `m` (32 bytes), the private key is the FIPS 203 expanded
//! `dk` (3168 bytes). mlkem-native itself runs the public-key modulus check (encaps) and the decapsulation-key
//! hash check (decaps); each failure is an explicit error.

use nextssl_core::{
    Ciphertext, Kem, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes,
};

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod native {
    use core::ffi::c_int;
    use nextssl_core::{
        check_len, Ciphertext, Error, Len, PrivateKey, PublicKey, Result, Seed, SharedSecret,
    };
    use zeroize::Zeroizing;

    const PK: usize = 1568;
    const SK: usize = 3168;
    const CT: usize = 1568;
    const SS: usize = 32;
    const SEED: usize = 64;
    const COINS: usize = 32;

    extern "C" {
        #[link_name = "nextssl__ml_kem_1024_native__keypair_derand"]
        fn keypair_derand(pk: *mut u8, sk: *mut u8, coins: *const u8) -> c_int;
        #[link_name = "nextssl__ml_kem_1024_native__enc_derand"]
        fn enc_derand(ct: *mut u8, ss: *mut u8, pk: *const u8, coins: *const u8) -> c_int;
        #[link_name = "nextssl__ml_kem_1024_native__dec"]
        fn dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> c_int;
    }

    /// The compiled code needs AVX2 and BMI2.
    pub fn capable() -> bool {
        std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("bmi2")
    }

    /// Only call when [`capable`], like the two functions below.
    pub fn keygen(seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        check_len("seed", seed.len(), SEED, SEED)?;
        let mut pk = [0u8; PK];
        let mut sk = Zeroizing::new([0u8; SK]);
        // SAFETY: pk and sk are writable buffers of this parameter set's sizes, seed is 64 readable bytes.
        let rc =
            unsafe { keypair_derand(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_bytes().as_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("ml-kem-1024 keygen failed"));
        }
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk[..], Len::fixed(SK))?,
        ))
    }

    pub fn encaps(pk: &PublicKey, coins: &Seed) -> Result<(Ciphertext, SharedSecret)> {
        check_len("coins", coins.len(), COINS, COINS)?;
        check_len("pk", pk.len(), PK, PK)?;
        let mut ct = [0u8; CT];
        let mut ss = Zeroizing::new([0u8; SS]);
        // SAFETY: ct and ss are writable buffers of CT and 32 bytes, pk is PK and coins 32 readable bytes.
        let rc = unsafe {
            enc_derand(
                ct.as_mut_ptr(),
                ss.as_mut_ptr(),
                pk.as_bytes().as_ptr(),
                coins.as_bytes().as_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput(
                "ml-kem-1024 public key failed validation",
            ));
        }
        Ok((
            Ciphertext::from_bytes(&ct, Len::fixed(CT))?,
            SharedSecret::from_bytes(&ss[..], Len::fixed(SS))?,
        ))
    }

    pub fn decaps(sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        check_len("ct", ct.len(), CT, CT)?;
        check_len("sk", sk.len(), SK, SK)?;
        let mut ss = Zeroizing::new([0u8; SS]);
        // SAFETY: ss is 32 writable bytes, ct is CT and sk SK readable bytes.
        let rc = unsafe {
            dec(
                ss.as_mut_ptr(),
                ct.as_bytes().as_ptr(),
                sk.as_bytes().as_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput(
                "ml-kem-1024 private key failed validation",
            ));
        }
        SharedSecret::from_bytes(&ss[..], Len::fixed(SS))
    }
}

struct Imp {
    /// For CPUs and targets without the native code: the ml-kem-1024 crate (x86_64) or ml-kem-1024-libcrux.
    other: Box<dyn Kem>,
    #[cfg(target_arch = "x86_64")]
    native: bool,
}

impl Kem for Imp {
    fn sizes(&self) -> Sizes {
        self.other.sizes()
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        #[cfg(target_arch = "x86_64")]
        if self.native {
            return native::keygen(seed);
        }
        self.other.keygen_from_seed(seed)
    }

    fn encaps_from_coins(
        &self,
        pk: &PublicKey,
        coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        #[cfg(target_arch = "x86_64")]
        if self.native {
            return native::encaps(pk, coins);
        }
        self.other.encaps_from_coins(pk, coins)
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        #[cfg(target_arch = "x86_64")]
        if self.native {
            return native::decaps(sk, ct);
        }
        self.other.decaps(sk, ct)
    }
}

#[cfg(target_arch = "x86_64")]
use nextssl_algo_ml_kem_1024 as fallback;
#[cfg(not(target_arch = "x86_64"))]
use nextssl_algo_ml_kem_1024_libcrux as fallback;

/// Registry constructor. ML-KEM-1024 takes no parameters.
pub fn new(params: &Params) -> Result<Box<dyn Kem>> {
    Ok(Box::new(Imp {
        other: fallback::new(params)?,
        #[cfg(target_arch = "x86_64")]
        native: native::capable(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::{Error, Len};
    const PK: usize = 1568;
    const SK: usize = 3168;
    const CT: usize = 1568;
    const SS: usize = 32;
    const SEED: usize = 64;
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
