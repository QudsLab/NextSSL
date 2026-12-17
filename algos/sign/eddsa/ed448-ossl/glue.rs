//! Adapter: OpenSSL 3.5.6 Ed448 (crypto/ec/curve448, SHAKE256 by crypto/sha; symbols renamed `nextssl__ed448_ossl__*`)
//! -> nextssl `Sign`. Fast variant of `ed448` with the same encodings (RFC 8032): sk = the 57-byte seed, pk = 57 bytes,
//! sig = R || S (114 bytes), `ctx` = the RFC 8032 context string (0..=255 bytes). Ed448ph is a separate algorithm id.
//!
//! `sign` derives the public key again (it is part of the hash input and the caller passes only the seed); a prepared
//! key (`Sign::signing_key`, `nextssl_signer_new`) derives it once. Like the
//! ed448 crate, verification rejects a zero or out-of-range S, an identity R, an identity key, and set unused bits.
//! On wasm the ed448 crate does the work.

#[cfg(target_family = "wasm")]
pub use nextssl_algo_ed448::new;

#[cfg(not(target_family = "wasm"))]
pub use ossl::new;

#[cfg(not(target_family = "wasm"))]
mod ossl {
    use nextssl_core::{
        check_len, EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign,
        Signature as NxSignature, SigningKey, Sizes, Zeroizing,
    };

    const PK: usize = 57;
    const SIG: usize = 114;
    const CTX_MAX: usize = 255;

    #[allow(unsafe_code)]
    mod c {
        use core::ffi::{c_char, c_int, c_void};
        use core::ptr::null;

        extern "C" {
            #[link_name = "nextssl__ed448_ossl__ossl_ed448_public_from_private"]
            fn ed448_public(
                ctx: *const c_void,
                pk: *mut u8,
                sk: *const u8,
                propq: *const c_char,
            ) -> c_int;
            #[link_name = "nextssl__ed448_ossl__ossl_ed448_sign"]
            fn ed448_sign(
                ctx: *const c_void,
                sig: *mut u8,
                msg: *const u8,
                msg_len: usize,
                pk: *const u8,
                sk: *const u8,
                context: *const u8,
                context_len: usize,
                phflag: u8,
                propq: *const c_char,
            ) -> c_int;
            #[link_name = "nextssl__ed448_ossl__ossl_ed448_pubkey_verify"]
            fn ed448_pubkey_verify(pk: *const u8, len: usize) -> c_int;
            #[link_name = "nextssl__ed448_ossl__ossl_ed448_verify"]
            fn ed448_verify(
                ctx: *const c_void,
                msg: *const u8,
                msg_len: usize,
                sig: *const u8,
                pk: *const u8,
                context: *const u8,
                context_len: usize,
                phflag: u8,
                propq: *const c_char,
            ) -> c_int;
        }

        pub fn public(sk: &[u8; 57]) -> Option<[u8; 57]> {
            let mut pk = [0u8; 57];
            // SAFETY: 57-byte buffers as declared; shim.c does not use the library context or the property query.
            let ok = unsafe { ed448_public(null(), pk.as_mut_ptr(), sk.as_ptr(), null()) };
            (ok == 1).then_some(pk)
        }

        pub fn sign(sk: &[u8; 57], pk: &[u8; 57], msg: &[u8], ctx: &[u8]) -> Option<[u8; 114]> {
            let mut sig = [0u8; 114];
            // SAFETY: fixed-size buffers as declared, slices with their own lengths (the caller limits ctx to 255).
            let ok = unsafe {
                ed448_sign(
                    null(),
                    sig.as_mut_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    pk.as_ptr(),
                    sk.as_ptr(),
                    ctx.as_ptr(),
                    ctx.len(),
                    0,
                    null(),
                )
            };
            (ok == 1).then_some(sig)
        }

        pub fn valid_key(pk: &[u8; 57]) -> bool {
            // SAFETY: a 57-byte buffer and its length. Success is the C enum value -1, failure 0.
            unsafe { ed448_pubkey_verify(pk.as_ptr(), 57) != 0 }
        }

        pub fn verify(pk: &[u8; 57], msg: &[u8], ctx: &[u8], sig: &[u8; 114]) -> bool {
            // SAFETY: fixed-size buffers as declared, slices with their own lengths (the caller limits ctx to 255).
            let ok = unsafe {
                ed448_verify(
                    null(),
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_ptr(),
                    pk.as_ptr(),
                    ctx.as_ptr(),
                    ctx.len(),
                    0,
                    null(),
                )
            };
            ok == 1
        }
    }

    struct Ed448;

    const FAULT: Error = Error::Backend("ed448: out of memory");

    fn secret<'a>(what: &'static str, b: &'a [u8]) -> Result<&'a [u8; PK]> {
        check_len(what, b.len(), PK, PK)?;
        b.try_into().map_err(|_| Error::Backend("ed448 length"))
    }

    /// The encoding of the neutral element (x = 0, y = 1).
    fn identity(p: &[u8]) -> bool {
        p[0] == 1 && p[1..].iter().all(|b| *b == 0)
    }

    impl Sign for Ed448 {
        fn sizes(&self) -> Sizes {
            Sizes {
                pk: Some(Len::fixed(PK)),
                sk: Some(Len::fixed(PK)),
                sig: Some(Len::fixed(SIG)),
                seed: Some(Len::fixed(PK)),
                ctx: Some(Len::range(0, CTX_MAX)),
                ..Sizes::NONE
            }
        }

        fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
            let pk = c::public(secret("seed", seed.as_bytes())?).ok_or(FAULT)?;
            Ok((
                PublicKey::from_bytes(&pk, Len::fixed(PK))?,
                PrivateKey::from_bytes(seed.as_bytes(), Len::fixed(PK))?,
            ))
        }

        fn sign(
            &self,
            sk: &PrivateKey,
            msg: &[u8],
            ctx: &[u8],
            _rng: &mut dyn EntropySource,
        ) -> Result<NxSignature> {
            check_len("ctx", ctx.len(), 0, CTX_MAX)?;
            let sk = secret("sk", sk.as_bytes())?;
            let pk = c::public(sk).ok_or(FAULT)?;
            let sig = c::sign(sk, &pk, msg, ctx).ok_or(FAULT)?;
            NxSignature::from_bytes(&sig, Len::fixed(SIG))
        }

        fn verify(
            &self,
            pk: &PublicKey,
            msg: &[u8],
            ctx: &[u8],
            sig: &NxSignature,
        ) -> Result<bool> {
            check_len("ctx", ctx.len(), 0, CTX_MAX)?;
            check_len("pk", pk.len(), PK, PK)?;
            check_len("sig", sig.len(), SIG, SIG)?;
            let bad = |_| Error::Backend("ed448 length");
            let p: &[u8; PK] = pk.as_bytes().try_into().map_err(bad)?;
            let s: &[u8; SIG] = sig.as_bytes().try_into().map_err(bad)?;
            // RFC 8032 5.2.3: bits 448..=454 of an encoded point (R or A) are unused and must be zero.
            if p[PK - 1] & 0x7F != 0 {
                return Err(Error::InvalidInput(
                    "ed448 public key has non-zero unused bits",
                ));
            }
            if s[PK - 1] & 0x7F != 0 {
                return Err(Error::InvalidInput(
                    "ed448 signature R has non-zero unused bits",
                ));
            }
            if identity(p) || !c::valid_key(p) {
                return Err(Error::InvalidInput("ed448 public key is not a valid point"));
            }
            if identity(&s[..PK]) || s[PK..].iter().all(|b| *b == 0) {
                return Err(Error::InvalidInput("ed448 signature encoding"));
            }
            Ok(c::verify(p, msg, ctx, s))
        }

        /// Derives the public key once; every later signature skips that scalar multiplication,
        /// as `openssl speed` signs with an EVP_PKEY that holds both halves.
        fn signing_key(&self, sk: &PrivateKey) -> Result<Option<Box<dyn SigningKey>>> {
            let sk = secret("sk", sk.as_bytes())?;
            let pk = c::public(sk).ok_or(FAULT)?;
            Ok(Some(Box::new(Prepared {
                sk: Zeroizing::new(*sk),
                pk,
            })))
        }
    }

    /// A private seed with the public key derived from it (never one passed in).
    struct Prepared {
        sk: Zeroizing<[u8; PK]>,
        pk: [u8; PK],
    }

    impl SigningKey for Prepared {
        fn sign(
            &self,
            msg: &[u8],
            ctx: &[u8],
            _rng: &mut dyn EntropySource,
        ) -> Result<NxSignature> {
            check_len("ctx", ctx.len(), 0, CTX_MAX)?;
            let sig = c::sign(&self.sk, &self.pk, msg, ctx).ok_or(FAULT)?;
            NxSignature::from_bytes(&sig, Len::fixed(SIG))
        }
    }

    /// Registry constructor. Ed448 takes no parameters.
    pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
        Ok(Box::new(Ed448))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    use nextssl_core::{
        Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature as NxSignature,
    };
    use serde_json::Value as J;

    const PK: usize = 57;
    const SK: usize = 57;
    const SIG: usize = 114;
    const SEED: usize = 57;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hx(v: &J, k: &str) -> Vec<u8> {
        unhex(v[k].as_str().unwrap_or_else(|| panic!("missing {k}")))
    }
    fn hxo(v: &J, k: &str) -> Vec<u8> {
        v[k].as_str().map(unhex).unwrap_or_default()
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
    fn sg(b: &[u8]) -> NxSignature {
        NxSignature::from_bytes(b, any()).unwrap()
    }
    fn nxseed(b: &[u8]) -> Seed {
        Seed::from_bytes(b, any()).unwrap()
    }
    fn alg() -> Box<dyn Sign> {
        new(&Params::new()).unwrap()
    }

    #[test]
    fn rfc8032_section_7_4() {
        let j: J = serde_json::from_str(include_str!("kat/rfc8032-7.4.json")).unwrap();
        let v = j["vectors"].as_array().unwrap();
        assert_eq!(v.len(), 9);
        let mut rng = FixedEntropy::new(&[]);
        for t in v {
            let (p, s) = alg().keygen_from_seed(&nxseed(&hx(t, "sk"))).unwrap();
            assert_eq!(p.as_bytes(), hx(t, "pk"), "pk {}", t["id"]);
            let (msg, ctx) = (hx(t, "msg"), hxo(t, "ctx"));
            let sig = alg().sign(&s, &msg, &ctx, &mut rng).unwrap();
            assert_eq!(sig.as_bytes(), hx(t, "sig"), "sig {}", t["id"]);
            assert!(alg().verify(&p, &msg, &ctx, &sig).unwrap());
            assert!(!alg().verify(&p, b"tampered", &ctx, &sig).unwrap());
        }
    }

    #[test]
    fn wycheproof_ed448() {
        let j: J = serde_json::from_str(include_str!("kat/wycheproof-ed448_test.json")).unwrap();
        assert_eq!(j["numberOfTests"], 87);
        let (mut valid, mut invalid) = (0, 0);
        for g in j["testGroups"].as_array().unwrap() {
            let key = unhex(g["publicKey"]["pk"].as_str().unwrap());
            for t in g["tests"].as_array().unwrap() {
                let r = alg().verify(&pk(&key), &hx(t, "msg"), b"", &sg(&hx(t, "sig")));
                let id = &t["tcId"];
                match t["result"].as_str().unwrap() {
                    "valid" => {
                        assert!(matches!(r, Ok(true)), "valid rejected: tcId {id}");
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(!matches!(r, Ok(true)), "invalid accepted: tcId {id}");
                        invalid += 1;
                    }
                    other => panic!("unexpected result {other}"),
                }
            }
        }
        assert_eq!((valid, invalid), (17, 70));
    }

    #[test]
    fn acvp_eddsa_ed448() {
        let j: J = serde_json::from_str(include_str!("kat/acvp-eddsa-ed448.json")).unwrap();
        let kg = j["keygen"].as_array().unwrap();
        assert_eq!(kg.len(), 3);
        for t in kg {
            let (p, s) = alg().keygen_from_seed(&nxseed(&hx(t, "d"))).unwrap();
            assert_eq!(p.as_bytes(), hx(t, "q"), "keygen tcId {}", t["tcId"]);
            assert_eq!(s.as_bytes(), hx(t, "d"));
        }
        let sgn = j["siggen"].as_array().unwrap();
        assert_eq!(sgn.len(), 42);
        let mut rng = FixedEntropy::new(&[]);
        for t in sgn {
            let (p, s) = alg().keygen_from_seed(&nxseed(&hx(t, "d"))).unwrap();
            assert_eq!(p.as_bytes(), hx(t, "q"), "siggen key tcId {}", t["tcId"]);
            let (msg, ctx) = (hx(t, "message"), hxo(t, "context"));
            let sig = alg().sign(&s, &msg, &ctx, &mut rng).unwrap();
            assert_eq!(
                sig.as_bytes(),
                hx(t, "signature"),
                "siggen tcId {}",
                t["tcId"]
            );
        }
        let sv = j["sigver"].as_array().unwrap();
        assert_eq!(sv.len(), 5);
        let (mut pass, mut fail) = (0, 0);
        for t in sv {
            let (p, _) = alg().keygen_from_seed(&nxseed(&hx(t, "d"))).unwrap();
            assert_eq!(p.as_bytes(), hx(t, "q"));
            let r = alg().verify(&p, &hx(t, "message"), b"", &sg(&hx(t, "signature")));
            if t["testPassed"].as_bool().unwrap() {
                assert!(matches!(r, Ok(true)), "sigver tcId {}", t["tcId"]);
                pass += 1;
            } else {
                assert!(!matches!(r, Ok(true)), "sigver reject tcId {}", t["tcId"]);
                fail += 1;
            }
        }
        assert!(pass > 0 && fail > 0);
    }

    #[test]
    fn validation() {
        let a = alg();
        let mut rng = FixedEntropy::new(&[]);
        let (p, s) = a.keygen_from_seed(&nxseed(&[3u8; SEED])).unwrap();
        let sig = a.sign(&s, b"m", b"", &mut rng).unwrap();
        let bad = |r: Result<()>| matches!(r, Err(Error::InvalidLength { .. }));
        let ok255 = a.sign(&s, b"m", &[7u8; 255], &mut rng).unwrap();
        assert!(a.verify(&p, b"m", &[7u8; 255], &ok255).unwrap());
        assert!(!a.verify(&p, b"m", &[7u8; 254], &ok255).unwrap());
        assert!(bad(a.sign(&s, b"m", &[7u8; 256], &mut rng).map(|_| ())));
        assert!(bad(a.verify(&p, b"m", &[7u8; 256], &sig).map(|_| ())));
        assert!(bad(a
            .sign(&sk(&[0u8; SK - 1]), b"m", b"", &mut rng)
            .map(|_| ())));
        assert!(bad(a
            .keygen_from_seed(&nxseed(&[0u8; SEED + 1]))
            .map(|_| ())));
        assert!(bad(a
            .verify(&pk(&p.as_bytes()[1..]), b"m", b"", &sig)
            .map(|_| ())));
        assert!(bad(a
            .verify(&p, b"m", b"", &sg(&sig.as_bytes()[..SIG - 1]))
            .map(|_| ())));
        let mut flipped = sig.as_bytes().to_vec();
        flipped[0] ^= 1;
        assert!(!matches!(a.verify(&p, b"m", b"", &sg(&flipped)), Ok(true)));
        // a point that does not decode is an error, not Ok(false).
        let mut notpoint = [0xFFu8; PK];
        notpoint[PK - 1] = 0;
        assert!(matches!(
            a.verify(&pk(&notpoint), b"m", b"", &sig),
            Err(Error::InvalidInput(_))
        ));
        // keygen() draws exactly one 57-byte seed from the entropy source.
        let mut e = FixedEntropy::new(&[3u8; SEED]);
        let (p2, _) = a.keygen(&mut e).unwrap();
        assert_eq!(p2, p);
        assert_eq!(e.remaining(), 0);
    }

    /// Same keys and signatures as the ed448 crate, and the same answer for altered keys, signatures and messages.
    #[test]
    fn matches_reference() {
        let reference = nextssl_algo_ed448::new(&Params::new()).unwrap();
        let mut rng = FixedEntropy::new(&[]);
        let yes = |r: Result<bool>| matches!(r, Ok(true));
        for i in 0..48usize {
            let seed: Vec<u8> = (0..57).map(|j| (j * 29 + i * 71 + 5) as u8).collect();
            let seed = Seed::from_bytes(&seed, any()).unwrap();
            let msg: Vec<u8> = (0..i * 7).map(|j| (j * 7 + i) as u8).collect();
            let ctx = vec![i as u8; i * 5];
            let (p, s) = alg().keygen_from_seed(&seed).unwrap();
            let (rp, rs) = reference.keygen_from_seed(&seed).unwrap();
            assert_eq!((p.as_bytes(), s.as_bytes()), (rp.as_bytes(), rs.as_bytes()));
            let a = alg().sign(&s, &msg, &ctx, &mut rng).unwrap();
            assert_eq!(a, reference.sign(&s, &msg, &ctx, &mut rng).unwrap());
            assert!(alg().verify(&p, &msg, &ctx, &a).unwrap());
            assert!(!yes(alg().verify(&p, &msg, b"other", &a)));
            for bit in [i, 57 * 8 + i, 110 * 8 + i % 8] {
                let mut b = a.as_bytes().to_vec();
                b[bit / 8] ^= 1 << (bit % 8);
                let b = NxSignature::from_bytes(&b, any()).unwrap();
                assert!(!yes(alg().verify(&p, &msg, &ctx, &b)));
                assert!(!yes(reference.verify(&p, &msg, &ctx, &b)));
            }
        }
        // Keys: the neutral element, y = 0, y = p - 1, y = p, y = p + 1 and all ones, with R = neutral and S = 0,
        // which would satisfy the bare equation for small-order keys.
        let p = |lo: u8| {
            let mut k = vec![0xffu8; 57];
            (k[0], k[28], k[56]) = (lo, 0xfe, 0);
            k
        };
        let one = [&[1u8][..], &[0u8; 56]].concat();
        let mut over = vec![0u8; 57];
        over[28..56].fill(0xff);
        let zero_s = [&one[..], &[0u8; 57]].concat();
        for key in [one, vec![0u8; 57], p(0xfe), p(0xff), over, vec![0xff; 57]] {
            let key = PublicKey::from_bytes(&key, any()).unwrap();
            let sig = NxSignature::from_bytes(&zero_s, any()).unwrap();
            assert!(!yes(alg().verify(&key, b"m", b"", &sig)), "{key:?}");
            assert!(!yes(reference.verify(&key, b"m", b"", &sig)), "{key:?}");
        }
    }
}
