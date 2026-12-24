//! Adapter: composite signature `id-MLDSA87-RSA3072-PSS-SHA512` (RFC 10073): ML-DSA-87 with 3072-bit
//! RSASSA-PSS (MGF1-SHA-256, 32-byte salt) with SHA-256. No primitive is implemented here; this file follows the RFC:
//! `M' = Prefix || Label || len(ctx) || ctx || PH(M)`; ML-DSA signs `M'` with context `Label`, the RSA half signs `M'`; keys
//! and signatures are the concatenation of both halves (RSA keys as PKCS#1 DER, e = 65537). A signature is valid only if both
//! halves are. There is no key pair from a seed (`seed = 0`): `keygen` draws from the caller's entropy source.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use rsa::pkcs1::{
    DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey,
};
use rsa::signature::{RandomizedSigner, Verifier};
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use sha2::{Digest, Sha256, Sha512};

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA87-RSA3072-PSS-SHA512";
/// ML-DSA secret keys are the 32-byte seed.
const MSK: usize = 32;
const MPK: usize = 2592;
const MSIG: usize = 4627;
const BITS: usize = 3072;
const N: usize = BITS / 8;
const PK_MIN: usize = MPK + N + 8;
const PK_MAX: usize = MPK + N + 32;
const SK_MIN: usize = MSK + 3 * N;
const SK_MAX: usize = MSK + 5 * N + 64;
const SIG: usize = MSIG + N;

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

fn check_key(key: &impl PublicKeyParts) -> Result<()> {
    if key.n().bit_width() as usize != BITS {
        return Err(Error::InvalidInput("RSA modulus is not 3072 bits"));
    }
    if key.e_bytes().as_ref() != [0x01u8, 0x00, 0x01] {
        return Err(Error::InvalidInput("RSA public exponent must be 65537"));
    }
    Ok(())
}

fn message_representative(msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    let n =
        u8::try_from(ctx.len()).map_err(|_| Error::InvalidInput("ctx longer than 255 bytes"))?;
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(n);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&Sha512::digest(msg));
    Ok(m)
}

struct Composite {
    ml: Box<dyn Sign>,
}

impl Sign for Composite {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::range(PK_MIN, PK_MAX)),
            sk: Some(Len::range(SK_MIN, SK_MAX)),
            sig: Some(Len::fixed(SIG)),
            seed: Some(Len::fixed(0)),
            ctx: Some(Len::range(0, 255)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let ml = self.ml.keygen(rng)?;
        let k = with_rng(rng, |r| RsaPrivateKey::new(r, BITS))?
            .map_err(|_| Error::Backend("RSA key generation failed"))?;
        let sk_der = k
            .to_pkcs1_der()
            .map_err(|_| Error::Backend("RSA private key encoding"))?;
        let pk_der = k
            .to_public_key()
            .to_pkcs1_der()
            .map_err(|_| Error::Backend("RSA public key encoding"))?;
        let mut sk = Zeroizing::new(Vec::with_capacity(SK_MAX));
        sk.extend_from_slice(ml.1.as_bytes());
        sk.extend_from_slice(sk_der.as_bytes());
        Ok((
            PublicKey::from_vec(
                [ml.0.as_bytes(), pk_der.as_bytes()].concat(),
                Len::range(PK_MIN, PK_MAX),
            )?,
            PrivateKey::from_bytes(&sk, Len::range(SK_MIN, SK_MAX))?,
        ))
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        Len::range(SK_MIN, SK_MAX).check("sk", sk.len())?;
        let m = message_representative(msg, ctx)?;
        let (a, b) = sk.as_bytes().split_at(MSK);
        let a = PrivateKey::from_bytes(a, Len::fixed(MSK))?;
        let key = RsaPrivateKey::from_pkcs1_der(b)
            .map_err(|_| Error::InvalidInput("malformed RSA private key"))?;
        check_key(&key)?;
        key.validate()
            .map_err(|_| Error::InvalidInput("inconsistent RSA private key"))?;
        let s1 = self.ml.sign(&a, &m, LABEL, rng)?;
        let signer = rsa::pss::SigningKey::<Sha256>::new(key);
        let s2 = with_rng(rng, |r| signer.try_sign_with_rng(r, &m))?
            .map_err(|_| Error::Backend("RSA signing failed"))?;
        let s2: Box<[u8]> = s2.into();
        Signature::from_vec([s1.as_bytes(), &s2].concat(), Len::fixed(SIG))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        Len::range(PK_MIN, PK_MAX).check("pk", pk.len())?;
        Len::fixed(SIG).check("sig", sig.len())?;
        let m = message_representative(msg, ctx)?;
        let (a, b) = pk.as_bytes().split_at(MPK);
        let a = PublicKey::from_bytes(a, Len::fixed(MPK))?;
        let key = RsaPublicKey::from_pkcs1_der(b)
            .map_err(|_| Error::InvalidInput("malformed RSA public key"))?;
        check_key(&key)?;
        let (s1, s2) = sig.as_bytes().split_at(MSIG);
        let s1 = Signature::from_vec(s1.to_vec(), Len::fixed(MSIG))?;
        let s2 = rsa::pss::Signature::try_from(s2)
            .map_err(|_| Error::InvalidInput("malformed RSA signature"))?;
        let first = self.ml.verify(&a, &m, LABEL, &s1)?;
        let second = rsa::pss::VerifyingKey::<Sha256>::new(key)
            .verify(&m, &s2)
            .is_ok();
        Ok(first && second)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(Composite {
        ml: nextssl_algo_ml_dsa_87::new(&Params::new())?,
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

    /// The published signatures verify, and the published private key makes signatures that the published public key accepts.
    #[test]
    fn rfc_10073_vectors() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let g = new(&Params::new()).unwrap();
        let sk = unhex(&j["sk_hex"]);
        let sk = PrivateKey::from_bytes(&sk, Len::fixed(sk.len())).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let pk = unhex(&v["pk_hex"]);
            let pk = PublicKey::from_bytes(&pk, Len::fixed(pk.len())).unwrap();
            let (msg, ctx, sig) = (
                unhex(&v["msg_hex"]),
                unhex(&v["ctx_hex"]),
                unhex(&v["sig_hex"]),
            );
            let of = |s: &[u8]| Signature::from_vec(s.to_vec(), Len::fixed(s.len())).unwrap();
            assert!(g.verify(&pk, &msg, &ctx, &of(&sig)).unwrap());
            assert!(!g.verify(&pk, b"other", &ctx, &of(&sig)).unwrap());
            assert!(!g.verify(&pk, &msg, b"other", &of(&sig)).unwrap());
            // damage to either half is noticed
            for at in [5, MSIG + 20] {
                let mut bad = sig.clone();
                bad[at] ^= 1;
                assert!(!g.verify(&pk, &msg, &ctx, &of(&bad)).unwrap());
            }
            let mut rng = nextssl_core::testing::FixedEntropy::new(&[7; 4096]);
            let own = g.sign(&sk, &msg, &ctx, &mut rng).unwrap();
            assert!(g.verify(&pk, &msg, &ctx, &own).unwrap());
        }
    }
}
