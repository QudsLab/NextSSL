//! ML-DSA signature verification for certificates (webpki) and handshake signatures: pure ML-DSA,
//! empty context (draft-ietf-tls-mldsa, RFC 9881). Public keys arrive as the SPKI BIT STRING content.

use std::sync::OnceLock;

use nextssl_core::{Params, PublicKey, Sign, Signature};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
};
use rustls::SignatureScheme;

use crate::Profile;

pub(crate) struct MlDsa {
    name: &'static str,
    alg_id: AlgorithmIdentifier,
    get: fn() -> &'static dyn Sign,
}

impl core::fmt::Debug for MlDsa {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name)
    }
}

#[cfg(feature = "commonssl")]
pub(crate) fn ml_dsa_65() -> &'static dyn Sign {
    static C: OnceLock<Box<dyn Sign>> = OnceLock::new();
    crate::once(
        &C,
        || nextssl_algo_ml_dsa_65_libcrux::new(&Params::new()),
        "ml-dsa-65",
    )
}

pub(crate) fn ml_dsa_87() -> &'static dyn Sign {
    static C: OnceLock<Box<dyn Sign>> = OnceLock::new();
    crate::once(
        &C,
        || nextssl_algo_ml_dsa_87_libcrux::new(&Params::new()),
        "ml-dsa-87",
    )
}

#[cfg(feature = "commonssl")]
pub(crate) static ML_DSA_65: MlDsa = MlDsa {
    name: "ML-DSA-65",
    alg_id: alg_id::ML_DSA_65,
    get: ml_dsa_65,
};
pub(crate) static ML_DSA_87: MlDsa = MlDsa {
    name: "ML-DSA-87",
    alg_id: alg_id::ML_DSA_87,
    get: ml_dsa_87,
};

impl SignatureVerificationAlgorithm for MlDsa {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let s = (self.get)();
        let sizes = s.sizes();
        let pk = PublicKey::from_bytes(public_key, sizes.pk.ok_or(InvalidSignature)?)
            .map_err(|_| InvalidSignature)?;
        let sig = Signature::from_bytes(signature, sizes.sig.ok_or(InvalidSignature)?)
            .map_err(|_| InvalidSignature)?;
        match s.verify(&pk, message, &[], &sig) {
            Ok(true) => Ok(()),
            _ => Err(InvalidSignature),
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.alg_id
    }
}

#[cfg(feature = "commonssl")]
static WITH_65: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&ML_DSA_87, &ML_DSA_65],
    mapping: &[
        (SignatureScheme::ML_DSA_87, &[&ML_DSA_87]),
        (SignatureScheme::ML_DSA_65, &[&ML_DSA_65]),
    ],
};

static ONLY_87: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&ML_DSA_87],
    mapping: &[(SignatureScheme::ML_DSA_87, &[&ML_DSA_87])],
};

pub(crate) fn algorithms(profile: Profile) -> WebPkiSupportedAlgorithms {
    #[cfg(feature = "compat")]
    if profile == Profile::Compat {
        return crate::compat::ALGORITHMS;
    }
    #[cfg(feature = "commonssl")]
    if profile.allows_ml_dsa_65() {
        return WITH_65;
    }
    let _ = profile;
    ONLY_87
}
