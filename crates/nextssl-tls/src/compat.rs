//! `Profile::Compat` (cargo feature `compat`): what a client needs to reach today's public web servers.
//!
//! On top of CommonSSL: the groups X25519, secp256r1 and secp384r1 (RFC 8446 section 4.2.7), the suite
//! TLS_AES_128_GCM_SHA256, and classical certificates and handshake signatures: ECDSA P-256 with SHA-256, ECDSA P-384
//! with SHA-384, Ed25519, and RSA (2048, 3072 or 4096 bits, e = 65537) with SHA-256, PSS or PKCS#1 v1.5 (the latter for
//! certificates only, as TLS 1.3 demands). Other combinations (RSA with SHA-384/512, P-256 with SHA-384, ...) are
//! refused as unsupported. Local private keys stay ML-DSA: this is a client-side bridge, not a classical server.
//!
//! Only encodings are handled here (ECDSA-Sig-Value DER to `r || s`); every primitive is an algorithm crate.

use std::sync::OnceLock;

use nextssl_core::{Kex, Params, PrivateKey, PublicKey, Sign, Signature};
use pkcs8::der::asn1::UintRef;
use pkcs8::der::{Decode, Reader, SliceReader};
use rustls::crypto::{
    ActiveKeyExchange, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
};
use rustls::{Error, NamedGroup, PeerMisbehaved, SignatureScheme, SupportedCipherSuite};

use crate::verify::{ML_DSA_65, ML_DSA_87};
use crate::{kx, suites};

pub(crate) static SUITES: [SupportedCipherSuite; 3] = [
    SupportedCipherSuite::Tls13(&suites::TLS13_AES_256_GCM_SHA384),
    SupportedCipherSuite::Tls13(&suites::TLS13_CHACHA20_POLY1305_SHA256),
    SupportedCipherSuite::Tls13(&suites::TLS13_AES_128_GCM_SHA256),
];

pub(crate) static GROUPS: [&dyn SupportedKxGroup; 7] = [
    &kx::X25519MLKEM768,
    &kx::SECP384R1MLKEM1024,
    &kx::MLKEM1024,
    &kx::MLKEM768,
    &X25519,
    &SECP256R1,
    &SECP384R1,
];

macro_rules! ctor {
    ($f:ident, $t:ident, $krate:ident, $what:literal) => {
        fn $f() -> &'static dyn $t {
            static C: OnceLock<Box<dyn $t>> = OnceLock::new();
            crate::once(&C, || $krate::new(&Params::new()), $what)
        }
    };
}
ctor!(x25519, Kex, nextssl_algo_x25519, "x25519");
ctor!(p256, Kex, nextssl_algo_ecdh_p256, "ecdh-p256");
ctor!(p384, Kex, nextssl_algo_ecdh_p384, "ecdh-p384");
ctor!(ecdsa_p256, Sign, nextssl_algo_ecdsa_p256, "ecdsa-p256");
ctor!(ecdsa_p384, Sign, nextssl_algo_ecdsa_p384, "ecdsa-p384");
ctor!(ed25519, Sign, nextssl_algo_ed25519, "ed25519");
ctor!(
    pss_2048,
    Sign,
    nextssl_algo_rsa_pss_2048_sha256,
    "rsa-pss-2048-sha256"
);
ctor!(
    pss_3072,
    Sign,
    nextssl_algo_rsa_pss_3072_sha256,
    "rsa-pss-3072-sha256"
);
ctor!(
    pss_4096,
    Sign,
    nextssl_algo_rsa_pss_4096_sha256,
    "rsa-pss-4096-sha256"
);
ctor!(
    v15_2048,
    Sign,
    nextssl_algo_rsassa_pkcs1v15_2048_sha256,
    "rsassa-pkcs1v15-2048-sha256"
);
ctor!(
    v15_3072,
    Sign,
    nextssl_algo_rsassa_pkcs1v15_3072_sha256,
    "rsassa-pkcs1v15-3072-sha256"
);
ctor!(
    v15_4096,
    Sign,
    nextssl_algo_rsassa_pkcs1v15_4096_sha256,
    "rsassa-pkcs1v15-4096-sha256"
);

#[derive(Debug)]
struct EcGroup {
    name: NamedGroup,
    get: fn() -> &'static dyn Kex,
}

static X25519: EcGroup = EcGroup {
    name: NamedGroup::X25519,
    get: x25519,
};
static SECP256R1: EcGroup = EcGroup {
    name: NamedGroup::secp256r1,
    get: p256,
};
static SECP384R1: EcGroup = EcGroup {
    name: NamedGroup::secp384r1,
    get: p384,
};

impl SupportedKxGroup for EcGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut rng = crate::rng::entropy().map_err(|_| Error::General("no OS entropy".into()))?;
        let (pk, sk) = (self.get)()
            .keypair(&mut *rng)
            .map_err(|_| Error::General("key generation failed".into()))?;
        Ok(Box::new(ActiveEc {
            name: self.name,
            get: self.get,
            sk,
            pk: pk.as_bytes().to_vec(),
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.name
    }
}

struct ActiveEc {
    name: NamedGroup,
    get: fn() -> &'static dyn Kex,
    sk: PrivateKey,
    pk: Vec<u8>,
}

impl ActiveKeyExchange for ActiveEc {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let bad = || Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
        let kex = (self.get)();
        let pk = PublicKey::from_bytes(peer, kex.sizes().pk.ok_or_else(bad)?).map_err(|_| bad())?;
        // An off-curve point, or an all-zero X25519 result (RFC 8446 section 7.4.2), is an error of `agree`.
        let ss = kex.agree(&self.sk, &pk).map_err(|_| bad())?;
        Ok(SharedSecret::from(ss.as_bytes()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pk
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

enum Kind {
    /// ECDSA-Sig-Value DER on the wire, `r || s` with coordinates of this many bytes in the crate.
    Ecdsa(fn() -> &'static dyn Sign, usize),
    Raw(fn() -> &'static dyn Sign),
    /// 2048, 3072, 4096 bits: the signature is as long as the modulus, and the crate checks the modulus size.
    Rsa([fn() -> &'static dyn Sign; 3]),
}

struct Classical {
    name: &'static str,
    key: AlgorithmIdentifier,
    sig: AlgorithmIdentifier,
    kind: Kind,
}

impl core::fmt::Debug for Classical {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name)
    }
}

/// `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (RFC 3279), strict DER, to `r || s`.
fn ecdsa_fixed(der: &[u8], n: usize) -> Option<Vec<u8>> {
    let mut r = SliceReader::new(der).ok()?;
    let (a, b) = r
        .sequence(|r| Ok::<_, pkcs8::der::Error>((UintRef::decode(r)?, UintRef::decode(r)?)))
        .ok()?;
    r.finish().ok()?;
    let mut out = vec![0u8; 2 * n];
    for (i, v) in [a.as_bytes(), b.as_bytes()].into_iter().enumerate() {
        if v.len() > n {
            return None;
        }
        out[(i + 1) * n - v.len()..(i + 1) * n].copy_from_slice(v);
    }
    Some(out)
}

impl SignatureVerificationAlgorithm for Classical {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let fixed;
        let (alg, sig) = match &self.kind {
            Kind::Ecdsa(get, n) => {
                fixed = ecdsa_fixed(signature, *n).ok_or(InvalidSignature)?;
                (get(), &fixed[..])
            }
            Kind::Raw(get) => (get(), signature),
            Kind::Rsa([a, b, c]) => match signature.len() {
                256 => (a(), signature),
                384 => (b(), signature),
                512 => (c(), signature),
                _ => return Err(InvalidSignature),
            },
        };
        let sizes = alg.sizes();
        let pk = PublicKey::from_bytes(public_key, sizes.pk.ok_or(InvalidSignature)?)
            .map_err(|_| InvalidSignature)?;
        let sig = Signature::from_bytes(sig, sizes.sig.ok_or(InvalidSignature)?)
            .map_err(|_| InvalidSignature)?;
        match alg.verify(&pk, message, &[], &sig) {
            Ok(true) => Ok(()),
            _ => Err(InvalidSignature),
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.sig
    }
}

static ECDSA_P256: Classical = Classical {
    name: "ECDSA P-256 SHA-256",
    key: alg_id::ECDSA_P256,
    sig: alg_id::ECDSA_SHA256,
    kind: Kind::Ecdsa(ecdsa_p256, 32),
};
static ECDSA_P384: Classical = Classical {
    name: "ECDSA P-384 SHA-384",
    key: alg_id::ECDSA_P384,
    sig: alg_id::ECDSA_SHA384,
    kind: Kind::Ecdsa(ecdsa_p384, 48),
};
static ED25519: Classical = Classical {
    name: "Ed25519",
    key: alg_id::ED25519,
    sig: alg_id::ED25519,
    kind: Kind::Raw(ed25519),
};
static RSA_PSS: Classical = Classical {
    name: "RSA-PSS SHA-256",
    key: alg_id::RSA_ENCRYPTION,
    sig: alg_id::RSA_PSS_SHA256,
    kind: Kind::Rsa([pss_2048, pss_3072, pss_4096]),
};
static RSA_PKCS1: Classical = Classical {
    name: "RSA PKCS#1 v1.5 SHA-256",
    key: alg_id::RSA_ENCRYPTION,
    sig: alg_id::RSA_PKCS1_SHA256,
    kind: Kind::Rsa([v15_2048, v15_3072, v15_4096]),
};

pub(crate) static ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &ML_DSA_87,
        &ML_DSA_65,
        &ED25519,
        &ECDSA_P384,
        &ECDSA_P256,
        &RSA_PSS,
        &RSA_PKCS1,
    ],
    mapping: &[
        (SignatureScheme::ML_DSA_87, &[&ML_DSA_87]),
        (SignatureScheme::ML_DSA_65, &[&ML_DSA_65]),
        (SignatureScheme::ED25519, &[&ED25519]),
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[&ECDSA_P384]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[&ECDSA_P256]),
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1]),
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_der_is_strict() {
        // r = 0x80 (needs a sign byte), s = 1
        let ok = [0x30, 7, 2, 2, 0, 0x80, 2, 1, 1];
        let mut want = vec![0u8; 64];
        want[31] = 0x80;
        want[63] = 1;
        assert_eq!(ecdsa_fixed(&ok, 32), Some(want));
        assert!(
            ecdsa_fixed(&[&ok[..], &[0]].concat(), 32).is_none(),
            "trailing"
        );
        assert!(
            ecdsa_fixed(&[0x30, 6, 2, 1, 0x80, 2, 1, 1], 32).is_none(),
            "negative"
        );
        assert!(
            ecdsa_fixed(&[0x30, 7, 2, 2, 0, 1, 2, 1, 1], 32).is_none(),
            "padded"
        );
        assert!(ecdsa_fixed(&ok[..5], 32).is_none(), "truncated");
        let mut long = vec![0x30, 38, 2, 33, 1];
        long.extend([0u8; 32]);
        long.extend([2, 1, 1]);
        assert!(ecdsa_fixed(&long, 32).is_none(), "r longer than the order");
    }
}
