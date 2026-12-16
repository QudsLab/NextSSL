//! Adapter: graviola P-384 (s2n-bignum's x86_64 / aarch64 assembly in Rust) -> nextssl `Kex`. Fast variant of
//! `ecdh-p384` with the same encodings: sk = the big-endian scalar (48 bytes, 1 <= d < n), pk = the SEC 1
//! uncompressed point (validated to be on the curve), ss = the raw x-coordinate.
//!
//! CPUs without the instructions graviola needs (AES, PCLMULQDQ, BMI1/2, ADX, AVX2; on aarch64 AES, PMULL, SHA-2)
//! and other targets run the ecdh-p384 crate. Same results either way.

use nextssl_core::{
    EntropySource, Kex, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes,
};

struct Ecdh(Box<dyn Kex>);

/// graviola asserts these features at every entry point; ask first and use the portable crate without them.
#[cfg(all(
    not(miri),
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", not(target_os = "windows"))
    )
))]
fn fast() -> bool {
    #[cfg(target_arch = "x86_64")]
    if !std::arch::is_x86_feature_detected!("bmi2") {
        return false;
    }
    graviola::util::is_cpu_supported()
}

#[cfg(all(
    not(miri),
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", not(target_os = "windows"))
    )
))]
mod g {
    use graviola::key_agreement::p384::{PublicKey as UpPublic, StaticPrivateKey};
    use nextssl_core::{
        EntropySource, Error, Len, PrivateKey, PublicKey, Result, Seed, SharedSecret, Zeroize,
        Zeroizing,
    };

    const PK: usize = 97;
    const SK: usize = 48;
    const SS: usize = 48;
    const KEYGEN_TRIES: usize = 64;

    fn secret(bytes: &[u8]) -> Result<StaticPrivateKey> {
        StaticPrivateKey::from_bytes(bytes)
            .map_err(|_| Error::InvalidInput("NIST P-384 scalar is zero or out of range"))
    }

    fn pack(key: &StaticPrivateKey, sk: &[u8]) -> Result<(PublicKey, PrivateKey)> {
        Ok((
            PublicKey::from_bytes(&key.public_key_uncompressed(), Len::fixed(PK))?,
            PrivateKey::from_bytes(sk, Len::fixed(SK))?,
        ))
    }

    pub fn keypair_from_seed(seed: &Seed, min: usize) -> Result<(PublicKey, PrivateKey)> {
        nextssl_core::check_len("seed", seed.len(), min, SK)?;
        // A shorter seed is the scalar left-padded with zeros.
        let mut full = Zeroizing::new([0u8; SK]);
        full[SK - seed.len()..].copy_from_slice(seed.as_bytes());
        pack(&secret(&full[..])?, &full[..])
    }

    pub fn keypair(rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        // As the base crate (FIPS 186-5 B.4.2, testing candidates): draw a field-size string, accept it if
        // 1 <= d < n, otherwise draw again.
        let mut buf = Zeroizing::new([0u8; SK]);
        for _ in 0..KEYGEN_TRIES {
            rng.fill(&mut buf[..])?;
            if let Ok(key) = secret(&buf[..]) {
                return pack(&key, &buf[..]);
            }
        }
        Err(Error::Backend(
            "ecdh keygen: no valid scalar after 64 draws",
        ))
    }

    pub fn agree(sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        nextssl_core::check_len("sk", sk.len(), SK, SK)?;
        nextssl_core::check_len("pk", peer_pk.len(), PK, PK)?;
        if peer_pk.as_bytes()[0] != 0x04 {
            return Err(Error::InvalidInput(
                "NIST P-384 public key must be an uncompressed point",
            ));
        }
        let key = secret(sk.as_bytes())?;
        let peer = UpPublic::from_x962_uncompressed(peer_pk.as_bytes())
            .map_err(|_| Error::InvalidInput("NIST P-384 public key is not a valid point"))?;
        // The upstream checks the result against the curve equation; an error there is a computation fault.
        let mut shared = key
            .diffie_hellman(&peer)
            .map_err(|_| Error::Backend("NIST P-384 ECDH fault"))?;
        let out = SharedSecret::from_bytes(&shared.0, Len::fixed(SS));
        shared.0.zeroize();
        out
    }
}

impl Kex for Ecdh {
    fn sizes(&self) -> Sizes {
        self.0.sizes()
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        #[cfg(all(
            not(miri),
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_os = "windows"))
            )
        ))]
        if fast() {
            let min = self.0.sizes().seed.map_or(48, |l| l.min());
            return g::keypair_from_seed(seed, min);
        }
        self.0.keypair_from_seed(seed)
    }

    fn keypair(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        #[cfg(all(
            not(miri),
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_os = "windows"))
            )
        ))]
        if fast() {
            return g::keypair(rng);
        }
        self.0.keypair(rng)
    }

    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        #[cfg(all(
            not(miri),
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_os = "windows"))
            )
        ))]
        if fast() {
            return g::agree(sk, peer_pk);
        }
        self.0.agree(sk, peer_pk)
    }
}

/// Registry constructor. NIST P-384 ECDH takes no parameters.
pub fn new(params: &Params) -> Result<Box<dyn Kex>> {
    Ok(Box::new(Ecdh(nextssl_algo_ecdh_p384::new(params)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    use nextssl_core::{Error, Len};
    use serde_json::Value as J;

    const ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
    const PK: usize = 97;
    const SK: usize = 48;
    const SS: usize = 48;
    const SEED_MAX: usize = 48;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hx(v: &J, k: &str) -> Vec<u8> {
        unhex(v[k].as_str().unwrap_or_else(|| panic!("missing {k}")))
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
    fn nxseed(b: &[u8]) -> Seed {
        Seed::from_bytes(b, any()).unwrap()
    }
    fn alg() -> Box<dyn Kex> {
        new(&Params::new()).unwrap()
    }
    /// Wycheproof private keys carry a sign byte or are shorter than the field: normalise.
    fn scalar(b: &[u8]) -> Vec<u8> {
        let mut b = b;
        while b.len() > SK && b[0] == 0 {
            b = &b[1..];
        }
        let mut out = vec![0u8; SK.saturating_sub(b.len())];
        out.extend_from_slice(b);
        out
    }

    #[test]
    fn wycheproof_ecpoint() {
        let j: J = serde_json::from_str(include_str!(
            "kat/wycheproof-ecdh_secp384r1_ecpoint_test.json"
        ))
        .unwrap();
        assert_eq!(j["numberOfTests"], 790);
        let (mut valid, mut invalid, mut compressed, mut acceptable) = (0, 0, 0, 0);
        for g in j["testGroups"].as_array().unwrap() {
            for t in g["tests"].as_array().unwrap() {
                let id = &t["tcId"];
                let public = hx(t, "public");
                let private = scalar(&hx(t, "private"));
                let r = alg().agree(&sk(&private), &pk(&public));
                match t["result"].as_str().unwrap() {
                    "valid" if public.len() == PK => {
                        let got = r.unwrap_or_else(|e| panic!("valid rejected: tcId {id}: {e:?}"));
                        assert_eq!(got.as_bytes(), hx(t, "shared"), "shared tcId {id}");
                        valid += 1;
                    }
                    "valid" => {
                        // Compressed encodings are valid for Wycheproof; this algorithm accepts
                        // uncompressed points only and says so with an explicit error.
                        assert_eq!(public.len(), 1 + SK, "unexpected encoding tcId {id}");
                        assert!(matches!(r, Err(Error::InvalidLength { .. })), "tcId {id}");
                        compressed += 1;
                    }
                    "invalid" => {
                        assert!(r.is_err(), "invalid accepted: tcId {id}");
                        invalid += 1;
                    }
                    "acceptable" => acceptable += 1,
                    other => panic!("unknown result {other}"),
                }
            }
        }
        assert_eq!((valid, invalid, compressed, acceptable), (771, 18, 0, 1));
    }

    #[test]
    fn agreement_and_seed_forms() {
        let a = alg();
        let (pa, sa) = a.keypair_from_seed(&nxseed(&[0x11u8; 32])).unwrap();
        let (pb, sb) = a.keypair_from_seed(&nxseed(&[0x22u8; 32])).unwrap();
        assert_eq!(pa.len(), PK);
        assert_eq!(sa.len(), SK);
        let s1 = a.agree(&sa, &pb).unwrap();
        let s2 = a.agree(&sb, &pa).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), SS);
        // a shorter seed is the zero-extended scalar: same key as the padded form
        let mut padded = vec![0u8; SEED_MAX - 32];
        padded.extend_from_slice(&[0x11u8; 32]);
        let (pa2, sa2) = a.keypair_from_seed(&nxseed(&padded)).unwrap();
        assert_eq!(pa2, pa);
        assert_eq!(sa2.as_bytes(), sa.as_bytes());
        // random path reads one field element
        let mut e = FixedEntropy::new(&[0x01u8; SK]);
        let (pr, _) = a.keypair(&mut e).unwrap();
        assert_eq!(pr.len(), PK);
        let mut dry = FixedEntropy::new(&[]);
        assert!(a.keypair(&mut dry).is_err());
    }

    #[test]
    fn validation() {
        let a = alg();
        let (pa, sa) = a.keypair_from_seed(&nxseed(&[0x11u8; 32])).unwrap();
        let bad_len = |r: Result<()>| matches!(r, Err(Error::InvalidLength { .. }));
        let bad_in = |r: Result<()>| matches!(r, Err(Error::InvalidInput(_)));
        assert!(bad_len(
            a.keypair_from_seed(&nxseed(&[1u8; 31])).map(|_| ())
        ));
        assert!(bad_len(
            a.keypair_from_seed(&nxseed(&[1u8; SEED_MAX + 1]))
                .map(|_| ())
        ));
        assert!(bad_in(a.keypair_from_seed(&nxseed(&[0u8; 32])).map(|_| ())));
        assert!(bad_in(
            a.keypair_from_seed(&nxseed(&[0xFFu8; SEED_MAX]))
                .map(|_| ())
        ));
        assert!(bad_len(a.agree(&sk(&[1u8; SK - 1]), &pa).map(|_| ())));
        assert!(bad_len(a.agree(&sa, &pk(&pa.as_bytes()[1..])).map(|_| ())));
        assert!(bad_in(a.agree(&sk(&[0u8; SK]), &pa).map(|_| ())));
        let mut off = pa.as_bytes().to_vec();
        off[PK - 1] ^= 1;
        assert!(bad_in(a.agree(&sa, &pk(&off)).map(|_| ())));
        let mut tag = pa.as_bytes().to_vec();
        tag[0] = 6;
        assert!(bad_in(a.agree(&sa, &pk(&tag)).map(|_| ())));
        assert!(bad_in(a.agree(&sa, &pk(&[0u8; PK])).map(|_| ())));
    }

    /// Same keys and secrets as the ecdh-p384 crate, for scalars next to both ends of the range and others.
    #[test]
    fn matches_reference() {
        let reference = nextssl_algo_ecdh_p384::new(&Params::new()).unwrap();
        let (peer, _) = reference.keypair_from_seed(&nxseed(&[0x35u8; SK])).unwrap();
        let mut scalars: Vec<Vec<u8>> = vec![vec![0u8; SK]; 4];
        for (i, s) in scalars.iter_mut().enumerate() {
            s[SK - 1] = i as u8 + 1;
        }
        for i in 0..40u32 {
            scalars.push(
                (0..SK as u32)
                    .map(|j| (i * 37 + j * (2 * i + 91)) as u8 & 0x7f | 1)
                    .collect(),
            );
        }
        // n itself (out of range), n - 1, n - 2, n - 3.
        let mut top = unhex(ORDER);
        for _ in 0..4 {
            scalars.push(top.clone());
            top[SK - 1] -= 1;
        }
        let mut ok = 0;
        for s in &scalars {
            let a = reference.keypair_from_seed(&nxseed(s));
            let b = alg().keypair_from_seed(&nxseed(s));
            assert_eq!(a.is_ok(), b.is_ok());
            let (Ok((pa, ka)), Ok((pb, kb))) = (a, b) else {
                continue;
            };
            assert_eq!(pa, pb);
            assert_eq!(ka.as_bytes(), kb.as_bytes());
            assert_eq!(
                reference.agree(&ka, &peer).unwrap(),
                alg().agree(&kb, &peer).unwrap()
            );
            ok += 1;
        }
        assert_eq!(ok, scalars.len() - 1);
        // Fresh keys from the same entropy, the first draw (all ones) out of range.
        let draws = [[0xffu8; SK], [0x17; SK]].concat();
        let a = alg().keypair(&mut FixedEntropy::new(&draws));
        let b = reference.keypair(&mut FixedEntropy::new(&draws));
        let ((pa, ka), (pb, kb)) = (a.unwrap(), b.unwrap());
        assert_eq!(pa, pb);
        assert_eq!(ka.as_bytes(), kb.as_bytes());
    }
}
