//! Adapter: s2n-bignum X25519 (x86_64 assembly; symbols renamed `nextssl__x25519_s2n__*`) -> nextssl `Kex`.
//! Fast variant of `x25519` with the same encodings (RFC 7748): sk = the 32-byte scalar (clamped inside the
//! upstream), pk/ss = 32-byte u-coordinates.
//!
//! CPUs with BMI2 and ADX run `curve25519_x25519_byte`, other x86_64 CPUs `curve25519_x25519_byte_alt`. Key
//! generation, and everything on other targets, is the x25519 crate. An all-zero shared secret (low-order peer
//! key, RFC 7748 section 6.1) is `Error::InvalidInput`, never returned.

#[cfg(target_arch = "x86_64")]
use nextssl_core::{Error, Len};
use nextssl_core::{Kex, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes};

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod asm {
    extern "C" {
        #[link_name = "nextssl__x25519_s2n__curve25519_x25519_byte"]
        fn x25519_adx(res: *mut u8, scalar: *const u8, point: *const u8);
        #[link_name = "nextssl__x25519_s2n__curve25519_x25519_byte_alt"]
        fn x25519_alt(res: *mut u8, scalar: *const u8, point: *const u8);
    }

    pub fn has_adx() -> bool {
        std::arch::is_x86_feature_detected!("bmi2") && std::arch::is_x86_feature_detected!("adx")
    }

    /// `out = X25519(scalar, point)`. `adx` asks for the BMI2/ADX form, which runs only when the CPU has both.
    pub fn x25519(adx: bool, out: &mut [u8; 32], scalar: &[u8; 32], point: &[u8; 32]) {
        let f = if adx && has_adx() {
            x25519_adx
        } else {
            x25519_alt
        };
        // SAFETY: the three arguments are 32-byte buffers (out writable and distinct from the inputs), which is
        // what the functions read and write; the ADX form was picked only on a CPU with BMI2 and ADX.
        unsafe { f(out.as_mut_ptr(), scalar.as_ptr(), point.as_ptr()) }
    }
}

struct X25519(Box<dyn Kex>);

#[cfg(target_arch = "x86_64")]
fn agree_asm(adx: bool, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
    nextssl_core::check_len("sk", sk.len(), 32, 32)?;
    nextssl_core::check_len("pk", peer_pk.len(), 32, 32)?;
    let bad = |_| Error::Backend("x25519 length");
    let k: &[u8; 32] = sk.as_bytes().try_into().map_err(bad)?;
    let u: &[u8; 32] = peer_pk.as_bytes().try_into().map_err(bad)?;
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    asm::x25519(adx, &mut out, k, u);
    if out.iter().fold(0u8, |a, b| a | b) == 0 {
        return Err(Error::InvalidInput(
            "x25519 shared secret is all-zero (low-order peer key)",
        ));
    }
    SharedSecret::from_bytes(&out[..], Len::fixed(32))
}

impl Kex for X25519 {
    fn sizes(&self) -> Sizes {
        self.0.sizes()
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        self.0.keypair_from_seed(seed)
    }

    #[cfg(target_arch = "x86_64")]
    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        agree_asm(true, sk, peer_pk)
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        self.0.agree(sk, peer_pk)
    }
}

/// Registry constructor. X25519 takes no parameters.
pub fn new(params: &Params) -> Result<Box<dyn Kex>> {
    Ok(Box::new(X25519(nextssl_algo_x25519::new(params)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    #[cfg(not(target_arch = "x86_64"))]
    use nextssl_core::{Error, Len};
    use serde_json::Value as J;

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
    const BASE: [u8; 32] = {
        let mut b = [0u8; 32];
        b[0] = 9;
        b
    };

    #[test]
    fn rfc7748_vectors() {
        let j: J = serde_json::from_str(include_str!("kat/rfc7748.json")).unwrap();
        // 5.2 function vectors (agree == X25519(k, u))
        let f = j["section_5_2_function"].as_array().unwrap();
        assert_eq!(f.len(), 2);
        for t in f {
            let r = alg().agree(&sk(&s(t, "scalar")), &pk(&s(t, "u"))).unwrap();
            assert_eq!(r.as_bytes(), s(t, "out"));
        }
        // 5.2 iterated: 1 and 1000 iterations (the 1,000,000 value is recorded, not run).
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
        // 6.1 Diffie-Hellman
        let d = &j["section_6_1_dh"];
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
    fn wycheproof_x25519() {
        let j: J = serde_json::from_str(include_str!("kat/wycheproof-x25519_test.json")).unwrap();
        assert_eq!(j["numberOfTests"], 518);
        let (mut ok, mut zero_rejected, mut n) = (0, 0, 0);
        for g in j["testGroups"].as_array().unwrap() {
            for t in g["tests"].as_array().unwrap() {
                n += 1;
                let want = s(t, "shared");
                let r = alg().agree(&sk(&s(t, "private")), &pk(&s(t, "public")));
                let id = &t["tcId"];
                if want.iter().all(|b| *b == 0) {
                    assert!(
                        matches!(r, Err(Error::InvalidInput(_))),
                        "zero secret returned: tcId {id}"
                    );
                    zero_rejected += 1;
                } else {
                    assert_eq!(r.unwrap().as_bytes(), want, "tcId {id}");
                    ok += 1;
                }
            }
        }
        assert_eq!(n, 518);
        assert_eq!(ok + zero_rejected, 518);
        assert_eq!(zero_rejected, 31);
    }

    #[test]
    fn rejects_zero_and_bad_lengths() {
        let a = alg();
        let (p, k) = a
            .keypair_from_seed(&Seed::from_bytes(&[5u8; 32], any()).unwrap())
            .unwrap();
        // zero point and a known small-order point both give the all-zero secret
        assert!(matches!(
            a.agree(&k, &pk(&[0u8; 32])),
            Err(Error::InvalidInput(_))
        ));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(matches!(
            a.agree(&k, &pk(&one)),
            Err(Error::InvalidInput(_))
        ));
        let bad = |r: Result<()>| matches!(r, Err(Error::InvalidLength { .. }));
        assert!(bad(a.agree(&k, &pk(&p.as_bytes()[1..])).map(|_| ())));
        assert!(bad(a.agree(&sk(&[0u8; 33]), &p).map(|_| ())));
        assert!(bad(a
            .keypair_from_seed(&Seed::from_bytes(&[0u8; 31], any()).unwrap())
            .map(|_| ())));
        let mut e = FixedEntropy::new(&[5u8; 32]);
        assert_eq!(a.keypair(&mut e).unwrap().0, p);
        assert_eq!(e.remaining(), 0);
    }

    /// Both assembly forms equal the x25519 crate on random scalars and points (non-canonical ones included).
    #[test]
    fn equals_x25519_crate() {
        let reference = nextssl_algo_x25519::new(&Params::new()).unwrap();
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = || {
            let mut b = [0u8; 32];
            for x in b.iter_mut() {
                st ^= st << 13;
                st ^= st >> 7;
                st ^= st << 17;
                *x = st as u8;
            }
            b
        };
        for i in 0..500usize {
            let (k, mut u) = (rnd(), rnd());
            if i % 10 == 0 {
                // u >= p = 2^255 - 19, with and without the ignored top bit
                u = [0xff; 32];
                u[0] = 0xed + (i / 10 % 19) as u8;
                u[31] = if i % 20 == 0 { 0x7f } else { 0xff };
            }
            let want = reference.agree(&sk(&k), &pk(&u));
            let got = [
                alg().agree(&sk(&k), &pk(&u)),
                #[cfg(target_arch = "x86_64")]
                agree_asm(false, &sk(&k), &pk(&u)),
            ];
            for g in got {
                assert_eq!(g.is_ok(), want.is_ok(), "{i}");
                if let (Ok(g), Ok(w)) = (g, &want) {
                    assert_eq!(g.as_bytes(), w.as_bytes(), "{i}");
                }
            }
        }
    }
}
