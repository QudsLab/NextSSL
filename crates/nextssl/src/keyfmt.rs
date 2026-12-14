//! Standard key containers, so keys move between NextSSL and OpenSSL (or any X.509 / PKCS#8 tool):
//! public keys as SubjectPublicKeyInfo (RFC 5280), private keys as PKCS#8 v1 / OneAsymmetricKey
//! (RFC 5958), each as DER or PEM (RFC 7468). Encoding and parsing use the RustCrypto `der`,
//! `spki` and `pkcs8` crates; nothing here is a hand-written parser.
//!
//! Supported algorithms and the private key inside PKCS#8:
//! - ML-DSA (RFC 9881): export the 32-byte seed form `[0]`. Import accepts the seed form and the
//!   "both" form (seed + expanded key, OpenSSL's default); in "both" the seed is used and the
//!   expanded key must match it in its public parts (rho and tr = SHAKE256(pk, 64)). The
//!   expanded-only form is `Error::Unsupported` (NextSSL keeps ML-DSA keys as seeds).
//! - ML-KEM (RFC 9935): export the expanded decapsulation key. Import accepts seed (64 bytes,
//!   expanded here), expanded, and "both" (the seed must expand to exactly the given key).
//! - SLH-DSA (RFC 9909): the raw private key, no inner wrapping.
//! - Ed25519, Ed448, X25519, X448 (RFC 8410): an inner OCTET STRING with the raw key.
//!
//! The algorithm comes from the OID only; parameters in the AlgorithmIdentifier must be absent,
//! as these RFCs require. PKCS#8 v2 (with an embedded public key) is refused rather than accepted
//! unchecked. Every length is checked against the algorithm's declared size.

use der::asn1::{AnyRef, BitStringRef, OctetStringRef};
use der::pem::LineEnding;
use der::{Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged};
use nextssl_core::{ct_eq, Len, Params, Seed};
use nextssl_registry::{all, allowed, new_kem_in, new_sign_in, new_xof_in, AlgoInfo, Policy};
use pkcs8::PrivateKeyInfoRef;
use spki::{AlgorithmIdentifier, ObjectIdentifier, SubjectPublicKeyInfoRef};

use crate::{Error, PrivateKey, PublicKey, Result, Zeroizing};

/// Output encoding of an exported key. Import detects PEM by its `-----BEGIN` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFormat {
    Der,
    Pem,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    MlDsa,
    MlKem,
    Raw,
    Curve,
}

const PUBLIC_LABEL: &str = "PUBLIC KEY";
const PRIVATE_LABEL: &str = "PRIVATE KEY";
const SEED_TAG: Tag = Tag::ContextSpecific {
    constructed: false,
    number: TagNumber(0),
};

fn shape(id: &str) -> Option<Shape> {
    match id {
        "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87" => Some(Shape::MlDsa),
        "ml-kem-512" | "ml-kem-768" | "ml-kem-1024" => Some(Shape::MlKem),
        "ed25519" | "ed448" | "x25519" | "x448" => Some(Shape::Curve),
        _ if id.starts_with("slh-dsa-sha2-") || id.starts_with("slh-dsa-shake-") => {
            Some(Shape::Raw)
        }
        _ => None,
    }
}

/// Size of the FIPS 204 expanded signing key, for the "both" form check.
fn mldsa_expanded_len(id: &str) -> usize {
    match id {
        "ml-dsa-44" => 2560,
        "ml-dsa-65" => 4032,
        _ => 4896,
    }
}

fn der_err(_: der::Error) -> Error {
    Error::InvalidInput("malformed DER key container")
}

fn check_policy(a: &AlgoInfo, policy: Policy) -> Result<()> {
    if allowed(a.tier, policy) {
        Ok(())
    } else {
        Err(Error::TierNotAllowed(a.tier))
    }
}

fn by_name(policy: Policy, alg: &str) -> Result<(&'static AlgoInfo, Shape, ObjectIdentifier)> {
    let a = nextssl_registry::lookup(alg).ok_or(Error::UnknownAlgorithm)?;
    check_policy(a, policy)?;
    let s = shape(a.id).ok_or(Error::Unsupported)?;
    let oid = ObjectIdentifier::new(a.oid).map_err(|_| Error::Unsupported)?;
    Ok((a, s, oid))
}

fn by_oid(
    policy: Policy,
    alg: &AlgorithmIdentifier<AnyRef<'_>>,
) -> Result<(&'static AlgoInfo, Shape)> {
    if alg.parameters.is_some() {
        return Err(Error::InvalidInput(
            "AlgorithmIdentifier parameters must be absent",
        ));
    }
    let oid = alg.oid.to_string();
    let a = all()
        .iter()
        .find(|a| a.oid == oid && shape(a.id).is_some())
        .ok_or(Error::UnknownAlgorithm)?;
    check_policy(a, policy)?;
    Ok((a, shape(a.id).ok_or(Error::Unsupported)?))
}

fn size(len: Option<Len>) -> Result<Len> {
    len.ok_or(Error::Unsupported)
}

fn pem_or_der(der: Vec<u8>, label: &str, fmt: KeyFormat) -> Result<Zeroizing<Vec<u8>>> {
    let der = Zeroizing::new(der);
    match fmt {
        KeyFormat::Der => Ok(der),
        KeyFormat::Pem => {
            let s = der::pem::encode_string(label, LineEnding::LF, &der)
                .map_err(|_| Error::Backend("PEM encoding"))?;
            Ok(Zeroizing::new(s.into_bytes()))
        }
    }
}

/// DER bytes of `data`: PEM (with exactly `label`) is decoded, anything else is taken as DER.
fn unpem(data: &[u8], label: &str) -> Result<Zeroizing<Vec<u8>>> {
    nextssl_core::check_len("key", data.len(), 1, nextssl_core::MAX_INPUT_LEN)?;
    if !data.starts_with(b"-----BEGIN") {
        return Ok(Zeroizing::new(data.to_vec()));
    }
    let (got, der) =
        der::pem::decode_vec(data).map_err(|_| Error::InvalidInput("malformed PEM"))?;
    let der = Zeroizing::new(der);
    if got != label {
        return Err(Error::InvalidInput("unexpected PEM label"));
    }
    Ok(der)
}

// ---- export -------------------------------------------------------------------------------

/// Public key as SubjectPublicKeyInfo.
pub fn export_public_in(
    policy: Policy,
    alg: &str,
    pk: &PublicKey,
    fmt: KeyFormat,
) -> Result<Vec<u8>> {
    let (a, _, oid) = by_name(policy, alg)?;
    size(a.sizes.pk)?.check("pk", pk.len())?;
    let spki = SubjectPublicKeyInfoRef {
        algorithm: AlgorithmIdentifier {
            oid,
            parameters: None,
        },
        subject_public_key: BitStringRef::from_bytes(pk.as_bytes()).map_err(der_err)?,
    };
    let der = spki.to_der().map_err(der_err)?;
    Ok(pem_or_der(der, PUBLIC_LABEL, fmt)?.to_vec())
}

/// Private key as PKCS#8 v1 (no embedded public key).
pub fn export_private_in(
    policy: Policy,
    alg: &str,
    sk: &PrivateKey,
    fmt: KeyFormat,
) -> Result<Zeroizing<Vec<u8>>> {
    let (a, s, oid) = by_name(policy, alg)?;
    size(a.sizes.sk)?.check("sk", sk.len())?;
    let raw = sk.as_bytes();
    let inner = Zeroizing::new(match s {
        Shape::MlDsa => AnyRef::new(SEED_TAG, raw)
            .map_err(der_err)?
            .to_der()
            .map_err(der_err)?,
        Shape::MlKem | Shape::Curve => OctetStringRef::new(raw)
            .map_err(der_err)?
            .to_der()
            .map_err(der_err)?,
        Shape::Raw => raw.to_vec(),
    });
    let pki = PrivateKeyInfoRef::new(
        AlgorithmIdentifier {
            oid,
            parameters: None,
        },
        OctetStringRef::new(&inner).map_err(der_err)?,
    );
    pem_or_der(pki.to_der().map_err(der_err)?, PRIVATE_LABEL, fmt)
}

// ---- import -------------------------------------------------------------------------------

/// Reads a SubjectPublicKeyInfo (DER or PEM). Returns the algorithm id and the raw public key.
pub fn import_public_in(policy: Policy, data: &[u8]) -> Result<(&'static str, PublicKey)> {
    let der = unpem(data, PUBLIC_LABEL)?;
    let spki = SubjectPublicKeyInfoRef::from_der(&der).map_err(der_err)?;
    let (a, _) = by_oid(policy, &spki.algorithm)?;
    let pk = spki
        .subject_public_key
        .as_bytes()
        .ok_or(Error::InvalidInput("public key BIT STRING has unused bits"))?;
    Ok((a.id, PublicKey::from_bytes(pk, size(a.sizes.pk)?)?))
}

/// Reads a PKCS#8 private key (DER or PEM). Returns the algorithm id and the private key in
/// NextSSL's own form (ML-DSA: seed; ML-KEM: expanded key; others: raw).
pub fn import_private_in(policy: Policy, data: &[u8]) -> Result<(&'static str, PrivateKey)> {
    let der = unpem(data, PRIVATE_LABEL)?;
    let pki = PrivateKeyInfoRef::from_der(&der).map_err(der_err)?;
    if pki.public_key.is_some() {
        return Err(Error::Unsupported);
    }
    let (a, s) = by_oid(policy, &pki.algorithm)?;
    let inner = pki.private_key.as_bytes();
    let skl = size(a.sizes.sk)?;
    let sk = match s {
        Shape::Raw => PrivateKey::from_bytes(inner, skl)?,
        Shape::Curve => {
            let o = <&OctetStringRef>::from_der(inner).map_err(der_err)?;
            PrivateKey::from_bytes(o.as_bytes(), skl)?
        }
        Shape::MlDsa => mldsa_private(a, inner)?,
        Shape::MlKem => mlkem_private(a, inner, skl)?,
    };
    Ok((a.id, sk))
}

/// `(seed, expanded)` of the RFC 9881 / RFC 9935 private key CHOICE; either may be absent.
type SeedAndExpanded<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

fn choice(inner: &[u8]) -> Result<SeedAndExpanded<'_>> {
    let any = AnyRef::from_der(inner).map_err(der_err)?;
    match any.tag() {
        t if t == SEED_TAG => Ok((Some(any.value()), None)),
        Tag::OctetString => Ok((None, Some(any.value()))),
        Tag::Sequence => {
            let mut r = SliceReader::new(any.value()).map_err(der_err)?;
            let seed = <&OctetStringRef>::decode(&mut r).map_err(der_err)?;
            let exp = <&OctetStringRef>::decode(&mut r).map_err(der_err)?;
            r.finish().map_err(der_err)?;
            Ok((Some(seed.as_bytes()), Some(exp.as_bytes())))
        }
        _ => Err(Error::InvalidInput("unknown private key form")),
    }
}

fn mldsa_private(a: &AlgoInfo, inner: &[u8]) -> Result<PrivateKey> {
    let (seed, expanded) = choice(inner)?;
    let seed = seed.ok_or(Error::Unsupported)?;
    let sk = PrivateKey::from_bytes(seed, size(a.sizes.sk)?)?;
    if let Some(exp) = expanded {
        nextssl_core::check_len(
            "expanded key",
            exp.len(),
            mldsa_expanded_len(a.id),
            mldsa_expanded_len(a.id),
        )?;
        let signer = new_sign_in(all(), Policy::Any, a.id, &Params::new())?;
        let (pk, _) = signer.keygen_from_seed(&Seed::from_bytes(seed, Len::fixed(seed.len()))?)?;
        let mut tr = Zeroizing::new([0u8; 64]);
        new_xof_in(all(), Policy::Any, "shake256", &Params::new())?
            .squeeze(pk.as_bytes(), &mut *tr)?;
        // FIPS 204 sk = rho (32) || K (32) || tr (64) || ...; rho is the start of pk.
        if !ct_eq(&exp[..32], &pk.as_bytes()[..32]) || !ct_eq(&exp[64..128], &*tr) {
            return Err(Error::InvalidInput("ML-DSA seed and expanded key differ"));
        }
    }
    Ok(sk)
}

fn mlkem_private(a: &AlgoInfo, inner: &[u8], skl: Len) -> Result<PrivateKey> {
    let (seed, expanded) = choice(inner)?;
    let from_seed = match seed {
        Some(s) => {
            let kem = new_kem_in(all(), Policy::Any, a.id, &Params::new())?;
            let seed_len = size(a.sizes.seed)?;
            Some(kem.keygen_from_seed(&Seed::from_bytes(s, seed_len)?)?.1)
        }
        None => None,
    };
    match (from_seed, expanded) {
        (Some(sk), None) => Ok(sk),
        (None, Some(exp)) => PrivateKey::from_bytes(exp, skl),
        (Some(sk), Some(exp)) => {
            if ct_eq(sk.as_bytes(), exp) {
                Ok(sk)
            } else {
                Err(Error::InvalidInput("ML-KEM seed and expanded key differ"))
            }
        }
        (None, None) => Err(Error::InvalidInput("empty private key")),
    }
}

// ---- safe API -----------------------------------------------------------------------------

/// Public key as SubjectPublicKeyInfo (safe/standard tiers).
pub fn export_public(alg: &str, pk: &PublicKey, fmt: KeyFormat) -> Result<Vec<u8>> {
    export_public_in(Policy::Safe, alg, pk, fmt)
}

/// Private key as PKCS#8 (safe/standard tiers).
pub fn export_private(alg: &str, sk: &PrivateKey, fmt: KeyFormat) -> Result<Zeroizing<Vec<u8>>> {
    export_private_in(Policy::Safe, alg, sk, fmt)
}

/// SubjectPublicKeyInfo (DER or PEM) to `(algorithm id, public key)` (safe/standard tiers).
pub fn import_public(data: &[u8]) -> Result<(&'static str, PublicKey)> {
    import_public_in(Policy::Safe, data)
}

/// PKCS#8 (DER or PEM) to `(algorithm id, private key)` (safe/standard tiers).
pub fn import_private(data: &[u8]) -> Result<(&'static str, PrivateKey)> {
    import_private_in(Policy::Safe, data)
}
