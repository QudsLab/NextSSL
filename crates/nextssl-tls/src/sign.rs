//! ML-DSA private keys (PKCS#8, RFC 9881) and handshake signing (CertificateVerify).
//!
//! NextSSL's ML-DSA private key is the 32-byte seed (FIPS 204 xi), so a key must carry it: the
//! `seed` or `both` form of `ML-DSA-PrivateKey`. An expanded-only key is refused with an explicit
//! error. For `both`, the expanded key is not used; the public key derived from the seed is checked
//! against the PKCS#8 public key when present, and rustls checks it against the certificate
//! (`CertifiedKey::keys_match`) through `public_key()`.

use std::sync::Arc;

use nextssl_core::{Len, PrivateKey, Seed, Sign, Zeroizing};
use pkcs8::der::asn1::{AnyRef, BitStringRef};
use pkcs8::der::{Decode, Encode, Reader, SliceReader, Tag, Tagged};
use pkcs8::spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};
use pkcs8::{ObjectIdentifier, PrivateKeyInfoRef};
use rustls::crypto::KeyProvider;
use rustls::pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

#[cfg(feature = "commonssl")]
use crate::verify::ml_dsa_65;
use crate::verify::ml_dsa_87;
use crate::Profile;

const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
const SEED_LEN: usize = 32;

#[derive(Debug)]
struct Keys {
    #[cfg_attr(not(feature = "commonssl"), allow(dead_code))]
    allow_65: bool,
}

static WITH_65: Keys = Keys { allow_65: true };
static ONLY_87: Keys = Keys { allow_65: false };

pub(crate) fn key_provider(profile: Profile) -> &'static dyn KeyProvider {
    if profile.allows_ml_dsa_65() {
        &WITH_65
    } else {
        &ONLY_87
    }
}

fn bad(what: &str) -> Error {
    Error::General(format!("ML-DSA private key: {what}"))
}

/// The seed out of `ML-DSA-PrivateKey ::= CHOICE { seed [0] OCTET STRING (SIZE (32)),
/// expandedKey OCTET STRING, both SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING } }`.
fn seed_of(choice: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let any = AnyRef::from_der(choice).map_err(|_| bad("malformed DER"))?;
    // from_der consumed the whole input, and all three alternatives have one-byte identifiers.
    let seed = match choice.first() {
        Some(0x80) => any.value(),
        Some(0x04) => {
            return Err(bad(
                "expanded-only form; NextSSL needs the seed (RFC 9881 `seed` or `both`)",
            ))
        }
        Some(0x30) => {
            let mut r = SliceReader::new(any.value()).map_err(|_| bad("malformed DER"))?;
            let s = AnyRef::decode(&mut r).map_err(|_| bad("malformed DER"))?;
            let e = AnyRef::decode(&mut r).map_err(|_| bad("malformed DER"))?;
            r.finish().map_err(|_| bad("trailing data"))?;
            if s.tag() != Tag::OctetString || e.tag() != Tag::OctetString {
                return Err(bad("`both` must hold two OCTET STRINGs"));
            }
            s.value()
        }
        _ => return Err(bad("unknown ML-DSA-PrivateKey form")),
    };
    if seed.len() != SEED_LEN {
        return Err(bad("seed is not 32 bytes"));
    }
    Ok(Zeroizing::new(seed.to_vec()))
}

fn spki(oid: ObjectIdentifier, pk: &[u8]) -> Result<Vec<u8>, Error> {
    let info = SubjectPublicKeyInfoRef {
        algorithm: AlgorithmIdentifierRef {
            oid,
            parameters: None,
        },
        subject_public_key: BitStringRef::from_bytes(pk).map_err(|_| bad("public key"))?,
    };
    info.to_der().map_err(|_| bad("public key encoding"))
}

impl KeyProvider for Keys {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        let PrivateKeyDer::Pkcs8(der) = &key_der else {
            return Err(bad("only PKCS#8 keys are accepted"));
        };
        let info = PrivateKeyInfoRef::from_der(der.secret_pkcs8_der())
            .map_err(|_| bad("malformed PKCS#8"))?;
        if info.algorithm.parameters.is_some() {
            return Err(bad("algorithm parameters must be absent"));
        }
        let (scheme, get, oid): (SignatureScheme, fn() -> &'static dyn Sign, _) =
            match info.algorithm.oid {
                OID_ML_DSA_87 => (SignatureScheme::ML_DSA_87, ml_dsa_87, OID_ML_DSA_87),
                #[cfg(feature = "commonssl")]
                OID_ML_DSA_65 if self.allow_65 => {
                    (SignatureScheme::ML_DSA_65, ml_dsa_65, OID_ML_DSA_65)
                }
                OID_ML_DSA_65 => return Err(bad("ML-DSA-65 is not in this profile")),
                _ => {
                    return Err(Error::General(
                        "unsupported private key type: this profile signs with ML-DSA only".into(),
                    ))
                }
            };
        let seed = seed_of(info.private_key.as_bytes())?;
        let seed = Seed::from_bytes(&seed, Len::fixed(SEED_LEN)).map_err(|_| bad("seed"))?;
        let (pk, sk) = get()
            .keygen_from_seed(&seed)
            .map_err(|_| bad("key generation from seed failed"))?;
        if let Some(stated) = &info.public_key {
            if stated.as_bytes() != Some(pk.as_bytes()) {
                return Err(bad("public key does not match the seed"));
            }
        }
        Ok(Arc::new(MlDsaKey {
            scheme,
            get,
            sk: Arc::new(sk),
            spki: spki(oid, pk.as_bytes())?,
        }))
    }
}

struct MlDsaKey {
    scheme: SignatureScheme,
    get: fn() -> &'static dyn Sign,
    sk: Arc<PrivateKey>,
    spki: Vec<u8>,
}

impl core::fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsaKey")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl SigningKey for MlDsaKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.scheme).then(|| {
            Box::new(MlDsaSigner {
                scheme: self.scheme,
                get: self.get,
                sk: self.sk.clone(),
            }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        // rustls has no ML-DSA SignatureAlgorithm (TLS 1.2 only); its aws-lc provider uses Unknown(0).
        SignatureAlgorithm::Unknown(0)
    }
}

struct MlDsaSigner {
    scheme: SignatureScheme,
    get: fn() -> &'static dyn Sign,
    sk: Arc<PrivateKey>,
}

impl core::fmt::Debug for MlDsaSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsaSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl Signer for MlDsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rng = crate::rng::entropy().map_err(|_| Error::General("no OS entropy".into()))?;
        // Hedged ML-DSA, empty context (draft-ietf-tls-mldsa).
        let sig = (self.get)()
            .sign(&self.sk, message, &[], &mut *rng)
            .map_err(|_| Error::General("ML-DSA signing failed".into()))?;
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_forms() {
        let mut seed = vec![0x80, 32];
        seed.extend([7u8; 32]);
        assert_eq!(&**seed_of(&seed).unwrap(), &[7u8; 32]);

        let mut both = vec![0x30, 2 + 32 + 2 + 3, 0x04, 32];
        both.extend([9u8; 32]);
        both.extend([0x04, 3, 1, 2, 3]);
        assert_eq!(&**seed_of(&both).unwrap(), &[9u8; 32]);

        assert!(seed_of(&[0x04, 3, 1, 2, 3]).is_err(), "expanded only");
        assert!(seed_of(&[0x80, 31]).is_err(), "truncated");
        let mut short = vec![0x80, 31];
        short.extend([1u8; 31]);
        assert!(seed_of(&short).is_err(), "31-byte seed");
        let mut trailing = seed.clone();
        trailing.push(0);
        assert!(seed_of(&trailing).is_err(), "trailing byte");
    }
}
