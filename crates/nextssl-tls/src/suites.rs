//! The TLS 1.3 cipher suites (RFC 8446 appendix B.4), shaped as rustls' own definitions
//! (`src/crypto/ring/tls13.rs`); HKDF is rustls' `HkdfUsingHmac` over our HMAC. With the `quic`
//! feature each suite also carries its QUIC packet and header protection (RFC 9001 section 5).

use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::CipherSuiteCommon;
use rustls::{CipherSuite, Tls13CipherSuite};

use crate::{aead, hash, hmac};

pub(crate) static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &hash::SHA384,
        // draft-irtf-cfrg-aead-limits, as rustls.
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &HkdfUsingHmac(&hmac::HMAC_SHA384),
    aead_alg: &aead::AES_256_GCM,
    #[cfg(feature = "quic")]
    quic: Some(&crate::quic::AES_256_GCM),
    #[cfg(not(feature = "quic"))]
    quic: None,
};

#[cfg(feature = "commonssl")]
pub(crate) static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&hmac::HMAC_SHA256),
    aead_alg: &aead::CHACHA20_POLY1305,
    #[cfg(feature = "quic")]
    quic: Some(&crate::quic::CHACHA20_POLY1305),
    #[cfg(not(feature = "quic"))]
    quic: None,
};

/// TLS_AES_128_GCM_SHA256: offered only by `compat()`; with `quic` it is also the Initial-packet suite
/// (RFC 9001 section 5.2), which every QUIC endpoint needs whatever it negotiates afterwards.
#[cfg(any(feature = "compat", feature = "quic"))]
pub(crate) static TLS13_AES_128_GCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &HkdfUsingHmac(&hmac::HMAC_SHA256),
    aead_alg: &aead::AES_128_GCM,
    #[cfg(feature = "quic")]
    quic: Some(&crate::quic::AES_128_GCM),
    #[cfg(not(feature = "quic"))]
    quic: None,
};
