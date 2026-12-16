//! Adapter: OpenSSL 3.5.6 X448 (crypto/ec/curve448; symbols renamed `nextssl__x448_ossl__*`) -> nextssl `Kex`. Fast
//! variant of `x448` with the same encodings (RFC 7748): sk = the 56-byte scalar (clamped inside the upstream), pk/ss =
//! 56-byte u-coordinates. An all-zero shared secret (low-order peer key, RFC 7748 section 6.2) is `Error::InvalidInput`,
//! never returned. `keypair_from_seed` takes 32..=56 bytes, zero-extended at the high end. On wasm the x448 crate does
//! the work.

#[cfg(target_family = "wasm")]
pub use nextssl_algo_x448::new;

#[cfg(not(target_family = "wasm"))]
pub use ossl::new;

#[cfg(not(target_family = "wasm"))]
mod ossl {
    use nextssl_core::{
        check_len, EntropySource, Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed,
        SharedSecret, Sizes, Zeroizing,
    };

    const N: usize = 56;
    const SEED_MIN: usize = 32;

    #[allow(unsafe_code)]
    mod c {
        use core::ffi::c_int;
        extern "C" {
            #[link_name = "nextssl__x448_ossl__ossl_x448"]
            fn ossl_x448(out: *mut u8, sk: *const u8, peer: *const u8) -> c_int;
            #[link_name = "nextssl__x448_ossl__ossl_x448_public_from_private"]
            fn ossl_x448_public(out: *mut u8, sk: *const u8);
        }

        /// `out = X448(sk, peer)`; false when the result is all zero.
        pub fn x448(out: &mut [u8; 56], sk: &[u8; 56], peer: &[u8; 56]) -> bool {
            // SAFETY: three distinct 56-byte buffers, the sizes the function reads and writes.
            unsafe { ossl_x448(out.as_mut_ptr(), sk.as_ptr(), peer.as_ptr()) != 0 }
        }

        pub fn public(out: &mut [u8; 56], sk: &[u8; 56]) {
            // SAFETY: two distinct 56-byte buffers, the sizes the function reads and writes.
            unsafe { ossl_x448_public(out.as_mut_ptr(), sk.as_ptr()) }
        }
    }

    struct X448;

    impl Kex for X448 {
        fn sizes(&self) -> Sizes {
            Sizes {
                pk: Some(Len::fixed(N)),
                sk: Some(Len::fixed(N)),
                ss: Some(Len::fixed(N)),
                seed: Some(Len::range(SEED_MIN, N)),
                ..Sizes::NONE
            }
        }

        fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
            check_len("seed", seed.len(), SEED_MIN, N)?;
            let mut sk = Zeroizing::new([0u8; N]);
            sk[..seed.len()].copy_from_slice(seed.as_bytes());
            let mut pk = [0u8; N];
            c::public(&mut pk, &sk);
            Ok((
                PublicKey::from_bytes(&pk, Len::fixed(N))?,
                PrivateKey::from_bytes(&sk[..], Len::fixed(N))?,
            ))
        }

        fn keypair(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
            let mut buf = Zeroizing::new([0u8; N]);
            rng.fill(&mut buf[..])?;
            self.keypair_from_seed(&Seed::from_bytes(&buf[..], Len::fixed(N))?)
        }

        fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
            check_len("sk", sk.len(), N, N)?;
            check_len("pk", peer_pk.len(), N, N)?;
            let bad = |_| Error::Backend("x448 length");
            let k: &[u8; N] = sk.as_bytes().try_into().map_err(bad)?;
            let u: &[u8; N] = peer_pk.as_bytes().try_into().map_err(bad)?;
            let mut out = Zeroizing::new([0u8; N]);
            if !c::x448(&mut out, k, u) {
                return Err(Error::InvalidInput(
                    "x448 shared secret is all-zero (low-order peer key)",
                ));
            }
            SharedSecret::from_bytes(&out[..], Len::fixed(N))
        }
    }

    /// Registry constructor. X448 takes no parameters.
    pub fn new(_params: &Params) -> Result<Box<dyn Kex>> {
        Ok(Box::new(X448))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    use nextssl_core::{Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed};
    use serde_json::Value as J;

    const PK: usize = 56;
    const SK: usize = 56;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn any() -> Len {
        Len::range(0, usize::MAX)
    }
    fn pk(b: &[u8]) -> PublicKey {
        PublicKey::from_bytes(b, any()).unwrap()
    }
    fn sk(b: &[u8]) -> PrivateKey {
        PrivateKey::from_bytes(b, any()).unwrap()
    }
    fn alg() -> Box<dyn Kex> {
        new(&Params::new()).unwrap()
    }
    fn s(j: &J, k: &str) -> Vec<u8> {
        unhex(j[k].as_str().unwrap_or_else(|| panic!("missing {k}")))
    }
    const BASE: [u8; 56] = {
        let mut b = [0u8; 56];
        b[0] = 5;
        b
    };

    #[test]
    fn rfc7748_vectors() {
        let j: J = serde_json::from_str(include_str!("kat/rfc7748.json")).unwrap();
        let f = j["section_5_2_function"].as_array().unwrap();
        assert_eq!(f.len(), 2);
        for t in f {
            let r = alg().agree(&sk(&s(t, "scalar")), &pk(&s(t, "u"))).unwrap();
            assert_eq!(r.as_bytes(), s(t, "out"));
        }
        // iterated: 1 and 1000 iterations (the 1,000,000 value is recorded, not run).
        let it = &j["section_5_2_iterated"];
        let (mut k, mut u) = (s(it, "initial"), s(it, "initial"));
        for i in 1..=1000 {
            let out = alg().agree(&sk(&k), &pk(&u)).unwrap().as_bytes().to_vec();
            u = k;
            k = out;
            if i == 1 {
                assert_eq!(k, s(it, "after_1"));
            }
        }
        assert_eq!(k, s(it, "after_1000"));
        // section 6.2 Diffie-Hellman
        let d = &j["section_6_2_dh"];
        let a = Seed::from_bytes(&s(d, "alice_sk"), any()).unwrap();
        let b = Seed::from_bytes(&s(d, "bob_sk"), any()).unwrap();
        let (apk, ask) = alg().keypair_from_seed(&a).unwrap();
        let (bpk, bsk) = alg().keypair_from_seed(&b).unwrap();
        assert_eq!(apk.as_bytes(), s(d, "alice_pk"));
        assert_eq!(bpk.as_bytes(), s(d, "bob_pk"));
        assert_eq!(alg().agree(&ask, &bpk).unwrap().as_bytes(), s(d, "shared"));
        assert_eq!(alg().agree(&bsk, &apk).unwrap().as_bytes(), s(d, "shared"));
        assert_eq!(
            alg()
                .agree(&sk(&s(d, "alice_sk")), &pk(&BASE))
                .unwrap()
                .as_bytes(),
            s(d, "alice_pk")
        );
    }

    #[test]
    fn wycheproof_x448() {
        let j: J = serde_json::from_str(include_str!("kat/wycheproof-x448_test.json")).unwrap();
        assert_eq!(j["numberOfTests"], 510);
        let (mut ok, mut rejected, mut n) = (0, 0, 0);
        for g in j["testGroups"].as_array().unwrap() {
            for t in g["tests"].as_array().unwrap() {
                n += 1;
                let want = s(t, "shared");
                let public = s(t, "public");
                let r = alg().agree(&sk(&s(t, "private")), &pk(&public));
                let id = &t["tcId"];
                if want.iter().all(|b| *b == 0) || public.len() != PK {
                    // zero secret (low-order key) or a wrong-length key: explicit error.
                    assert!(r.is_err(), "zero secret / bad key accepted: tcId {id}");
                    rejected += 1;
                } else {
                    assert_eq!(r.unwrap().as_bytes(), want, "tcId {id}");
                    ok += 1;
                }
            }
        }
        assert_eq!(n, 510);
        assert_eq!((ok, rejected), (487, 23));
    }

    #[test]
    fn seeds_and_validation() {
        let a = alg();
        let (p, k) = a
            .keypair_from_seed(&Seed::from_bytes(&[5u8; 32], any()).unwrap())
            .unwrap();
        // a 32-byte seed is the scalar zero-extended at the high end
        let mut full = [5u8; 32].to_vec();
        full.extend_from_slice(&[0u8; 24]);
        let (p2, k2) = a
            .keypair_from_seed(&Seed::from_bytes(&full, any()).unwrap())
            .unwrap();
        assert_eq!(p, p2);
        assert_eq!(k.as_bytes(), k2.as_bytes());
        assert_eq!(k.len(), SK);
        assert!(matches!(
            a.agree(&k, &pk(&[0u8; 56])),
            Err(Error::InvalidInput(_))
        ));
        let mut one = [0u8; 56];
        one[0] = 1;
        assert!(matches!(
            a.agree(&k, &pk(&one)),
            Err(Error::InvalidInput(_))
        ));
        let bad = |r: Result<()>| matches!(r, Err(Error::InvalidLength { .. }));
        assert!(bad(a.agree(&k, &pk(&p.as_bytes()[1..])).map(|_| ())));
        assert!(bad(a.agree(&sk(&[0u8; 57]), &p).map(|_| ())));
        assert!(bad(a
            .keypair_from_seed(&Seed::from_bytes(&[0u8; 31], any()).unwrap())
            .map(|_| ())));
        assert!(bad(a
            .keypair_from_seed(&Seed::from_bytes(&[0u8; 57], any()).unwrap())
            .map(|_| ())));
        // keypair() draws exactly one 56-byte scalar.
        let mut e = FixedEntropy::new(
            &full[..32]
                .iter()
                .chain(&[0u8; 24])
                .copied()
                .collect::<Vec<u8>>(),
        );
        assert_eq!(a.keypair(&mut e).unwrap().0, p);
        assert_eq!(e.remaining(), 0);
        let mut dry = FixedEntropy::new(&[]);
        assert!(a.keypair(&mut dry).is_err());
    }

    /// Same public keys and shared secrets as the x448 crate, also for u-coordinates at and above p.
    #[test]
    fn matches_reference() {
        let reference = nextssl_algo_x448::new(&Params::new()).unwrap();
        for i in 0..64usize {
            let k: Vec<u8> = (0..56).map(|j| (j * 31 + i * 57 + 9) as u8).collect();
            let mut u: Vec<u8> = (0..56).map(|j| (j * 17 + i * 101 + 3) as u8).collect();
            if i >= 60 {
                // p = 2^448 - 2^224 - 1: values from p + 1 up.
                u = vec![0xff; 56];
                u[0] = 5 + i as u8;
                u[1..28].fill(0);
            }
            let seed = Seed::from_bytes(&k, any()).unwrap();
            let (p, s) = alg().keypair_from_seed(&seed).unwrap();
            let (rp, rs) = reference.keypair_from_seed(&seed).unwrap();
            assert_eq!((p.as_bytes(), s.as_bytes()), (rp.as_bytes(), rs.as_bytes()));
            assert_eq!(
                alg().agree(&s, &pk(&u)).unwrap(),
                reference.agree(&s, &pk(&u)).unwrap(),
                "case {i}"
            );
        }
    }
}
