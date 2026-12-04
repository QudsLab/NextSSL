//! Adapter: RustCrypto `rsa` 0.10.0 -> nextssl `Sign`, RSASSA-PSS (MGF1-SHA-256, salt length 32) with SHA-256 (RFC 8017), 3072-bit modulus, e = 65537.
//! pk = PKCS#1 DER RSAPublicKey, sk = PKCS#1 DER RSAPrivateKey, sig = modulus-length bytes.
//! Salt length is fixed at the digest length (32 bytes) for sign and verify (the RFC 8017 / TLS 1.3 / Wycheproof `mgf1_32` profile); a signature made with another salt length does not verify. Randomized: the salt comes from the caller's entropy source.
//! No context string (`ctx = 0`: a non-empty ctx is an error, never ignored). There is no deterministic seed (`seed = 0`):
//! `keygen_from_seed` is `Unsupported`, `keygen` draws from the caller's entropy source.
//! `verify` returns `Ok(false)` for every signature that does not verify (bad padding, bad hash, signature >= modulus) and
//! `Err` only for wrong lengths or a malformed or unsupported key.
//! The crate is built without `getrandom`, so signing does no blinding with hidden OS entropy; the modular exponentiation is
//! the crate's constant-time crypto-bigint one (RUSTSEC-2023-0071 hardening, still tracked upstream as work in progress).

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
};
use rsa::pkcs1::{
    DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey,
};
use rsa::signature::{RandomizedSigner, Verifier};
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use sha2::Sha256;

/// Bridges nextssl's `EntropySource` to rand_core 0.10's fallible traits: a failing source surfaces as an error
/// (never as zeros), and `with_rng` reports it as `Error::EntropyFailure`.
#[derive(Debug)]
struct EntropyErr;
impl core::fmt::Display for EntropyErr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("entropy source failed")
    }
}
impl core::error::Error for EntropyErr {}

struct Rng<'a> {
    src: &'a mut dyn EntropySource,
    failed: bool,
}
impl Rng<'_> {
    fn fill(&mut self, dst: &mut [u8]) -> core::result::Result<(), EntropyErr> {
        self.src.fill(dst).map_err(|_| {
            self.failed = true;
            EntropyErr
        })
    }
}
impl rand_core::TryRng for Rng<'_> {
    type Error = EntropyErr;
    fn try_next_u32(&mut self) -> core::result::Result<u32, EntropyErr> {
        let mut b = [0u8; 4];
        self.fill(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> core::result::Result<u64, EntropyErr> {
        let mut b = [0u8; 8];
        self.fill(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), EntropyErr> {
        self.fill(dst)
    }
}
impl rand_core::TryCryptoRng for Rng<'_> {}

/// Runs `f` with an upstream-compatible RNG drawing from `src`; a source failure wins over whatever `f` returned.
fn with_rng<T>(src: &mut dyn EntropySource, f: impl FnOnce(&mut Rng<'_>) -> T) -> Result<T> {
    let mut r = Rng { src, failed: false };
    let v = f(&mut r);
    if r.failed {
        Err(Error::EntropyFailure("entropy source failed"))
    } else {
        Ok(v)
    }
}

const BITS: usize = 3072;
const N: usize = BITS / 8;
const PK_MIN: usize = N + 8;
const PK_MAX: usize = N + 32;
const SK_MIN: usize = 3 * N;
const SK_MAX: usize = 5 * N + 64;

fn check_key(key: &impl PublicKeyParts) -> Result<()> {
    if key.n().bit_width() as usize != BITS {
        return Err(Error::InvalidInput("RSA modulus is not 3072 bits"));
    }
    if key.e_bytes().as_ref() != [0x01u8, 0x00, 0x01] {
        return Err(Error::InvalidInput("RSA public exponent must be 65537"));
    }
    Ok(())
}

fn pub_key(bytes: &[u8]) -> Result<RsaPublicKey> {
    Len::range(PK_MIN, PK_MAX).check("pk", bytes.len())?;
    let k = RsaPublicKey::from_pkcs1_der(bytes)
        .map_err(|_| Error::InvalidInput("malformed RSA public key"))?;
    check_key(&k)?;
    Ok(k)
}

fn priv_key(bytes: &[u8]) -> Result<RsaPrivateKey> {
    Len::range(SK_MIN, SK_MAX).check("sk", bytes.len())?;
    let k = RsaPrivateKey::from_pkcs1_der(bytes)
        .map_err(|_| Error::InvalidInput("malformed RSA private key"))?;
    check_key(&k)?;
    k.validate()
        .map_err(|_| Error::InvalidInput("inconsistent RSA private key"))?;
    Ok(k)
}

fn no_ctx(ctx: &[u8]) -> Result<()> {
    if ctx.is_empty() {
        Ok(())
    } else {
        Err(Error::InvalidInput("this algorithm has no context string"))
    }
}

struct S;

impl Sign for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::range(PK_MIN, PK_MAX)),
            sk: Some(Len::range(SK_MIN, SK_MAX)),
            sig: Some(Len::fixed(N)),
            seed: Some(Len::fixed(0)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let k = with_rng(rng, |r| RsaPrivateKey::new(r, BITS))?
            .map_err(|_| Error::Backend("RSA key generation failed"))?;
        let sk_der = k
            .to_pkcs1_der()
            .map_err(|_| Error::Backend("RSA private key encoding"))?;
        let pk_der = k
            .to_public_key()
            .to_pkcs1_der()
            .map_err(|_| Error::Backend("RSA public key encoding"))?;
        Ok((
            PublicKey::from_bytes(pk_der.as_bytes(), Len::range(PK_MIN, PK_MAX))?,
            PrivateKey::from_bytes(sk_der.as_bytes(), Len::range(SK_MIN, SK_MAX))?,
        ))
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        no_ctx(ctx)?;
        let key = priv_key(sk.as_bytes())?;
        let signer = rsa::pss::SigningKey::<Sha256>::new(key);
        let sig = with_rng(rng, |r| signer.try_sign_with_rng(r, msg))?
            .map_err(|_| Error::Backend("RSA signing failed"))?;
        let bytes: Box<[u8]> = sig.into();
        Signature::from_vec(bytes.into_vec(), Len::fixed(N))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        no_ctx(ctx)?;
        Len::fixed(N).check("sig", sig.len())?;
        let key = pub_key(pk.as_bytes())?;
        let vk = rsa::pss::VerifyingKey::<Sha256>::new(key);
        let s = rsa::pss::Signature::try_from(sig.as_bytes())
            .map_err(|_| Error::InvalidInput("malformed RSA signature"))?;
        Ok(vk.verify(msg, &s).is_ok())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as J;
    use std::path::PathBuf;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex length");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn load() -> J {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("wycheproof.json");
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    fn sig_of(bytes: Vec<u8>) -> Signature {
        let l = bytes.len();
        Signature::from_vec(bytes, Len::fixed(l)).unwrap()
    }

    #[test]
    fn sizes_match_metadata() {
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.sig, Some(Len::fixed(N)));
        assert_eq!(s.seed, Some(Len::fixed(0)));
        assert_eq!(s.ctx, Some(Len::fixed(0)));
    }

    /// Wycheproof: every `valid` vector verifies, no `invalid` vector does.
    #[test]
    fn wycheproof_valid_and_invalid() {
        let g = new(&Params::new()).unwrap();
        let doc = load();
        assert_eq!(doc["algorithm"], "rsa-pss-3072-sha256");
        let (mut valid, mut invalid) = (0, 0);
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let pk = PublicKey::from_vec(
                unhex(v["pk_hex"].as_str().unwrap()),
                Len::range(PK_MIN, PK_MAX),
            )
            .unwrap();
            let sig = sig_of(unhex(v["sig_hex"].as_str().unwrap()));
            let r = g.verify(&pk, &unhex(v["msg_hex"].as_str().unwrap()), b"", &sig);
            assert!(r.unwrap(), "valid vector rejected: {id}");
            valid += 1;
        }
        for v in doc["invalid"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let pk = PublicKey::from_vec(
                unhex(v["pk_hex"].as_str().unwrap()),
                Len::range(PK_MIN, PK_MAX),
            )
            .unwrap();
            let sig = sig_of(unhex(v["sig_hex"].as_str().unwrap()));
            let r = g.verify(&pk, &unhex(v["msg_hex"].as_str().unwrap()), b"", &sig);
            assert!(!matches!(r, Ok(true)), "invalid vector accepted: {id}");
            invalid += 1;
        }
        assert!(
            valid >= 5 && invalid >= 10,
            "too few: {valid} valid, {invalid} invalid"
        );
    }

    #[test]
    fn rejects_context_and_bad_lengths() {
        let g = new(&Params::new()).unwrap();
        let doc = load();
        let v = &doc["vectors"][0];
        let pk = PublicKey::from_vec(
            unhex(v["pk_hex"].as_str().unwrap()),
            Len::range(PK_MIN, PK_MAX),
        )
        .unwrap();
        let sig = sig_of(unhex(v["sig_hex"].as_str().unwrap()));
        let msg = unhex(v["msg_hex"].as_str().unwrap());
        assert!(g.verify(&pk, &msg, b"ctx", &sig).is_err(), "ctx ignored");
        let short = sig_of(vec![0u8; N - 1]);
        assert!(matches!(
            g.verify(&pk, &msg, b"", &short),
            Err(Error::InvalidLength { .. })
        ));
        let long = sig_of(vec![0u8; N + 1]);
        assert!(matches!(
            g.verify(&pk, &msg, b"", &long),
            Err(Error::InvalidLength { .. })
        ));
        let bad_pk = PublicKey::from_vec(vec![1u8; PK_MIN], Len::range(PK_MIN, PK_MAX)).unwrap();
        assert!(g.verify(&bad_pk, &msg, b"", &sig).is_err(), "garbage pk");
    }
}
