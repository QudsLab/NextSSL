//! TLS 1.3 for CommonSSL and TinySSL.
//!
//! The protocol engine is rustls 0.23.49, pinned and unmodified. This crate only supplies its
//! [`CryptoProvider`], built from NextSSL algorithm crates. Nothing here is a cryptographic primitive:
//!
//! - hashing, HMAC, AES-256-GCM, ChaCha20-Poly1305, ML-KEM, the hybrid groups, ML-DSA and the OS RNG
//!   are the existing algorithm crates (the same implementations as `profiles/*.toml` `[impl]`);
//! - HKDF is rustls' own `HkdfUsingHmac` over our HMAC;
//! - record protection follows rustls' ring provider (`src/crypto/ring/tls13.rs`) with the AEAD call
//!   replaced;
//! - DER for keys is RustCrypto `pkcs8`/`spki`.
//!
//! Profiles (quantum-hard rule, owner 2026-12-14). TLS 1.2 is never offered: it has no post-quantum
//! key exchange.
//!
//! | profile          | cipher suites                                    | groups                                                   | signatures           |
//! |------------------|--------------------------------------------------|----------------------------------------------------------|----------------------|
//! | CommonSSL        | AES_256_GCM_SHA384, CHACHA20_POLY1305_SHA256      | X25519MLKEM768, SecP384r1MLKEM1024, MLKEM1024, MLKEM768  | ML-DSA-87, ML-DSA-65 |
//! | CommonSSL strict | AES_256_GCM_SHA384, CHACHA20_POLY1305_SHA256      | SecP384r1MLKEM1024, MLKEM1024                            | ML-DSA-87            |
//! | TinySSL          | AES_256_GCM_SHA384                               | SecP384r1MLKEM1024, MLKEM1024                            | ML-DSA-87            |
//!
//! Certificates and handshake signatures are ML-DSA only: a peer that offers only classical
//! certificates (RSA, ECDSA, EdDSA) is refused with an explicit error, never accepted silently.

use std::sync::OnceLock;

pub use rustls;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::SupportedCipherSuite;

mod aead;
mod hash;
mod hmac;
mod kx;
mod rng;
mod sign;
mod suites;
mod verify;

/// Which product's algorithm set the provider is limited to. Without the `commonssl` feature (TinySSL
/// builds) only `TinySsl` exists, and the algorithms only CommonSSL uses are not compiled in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// CommonSSL core (category 3 and up).
    #[cfg(feature = "commonssl")]
    CommonSsl,
    /// CommonSSL strict (category 5).
    #[cfg(feature = "commonssl")]
    CommonSslStrict,
    /// TinySSL (strict subset).
    TinySsl,
}

impl Profile {
    /// Parses `commonssl`, `commonssl-strict`, `tinyssl`; anything else is `None`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            #[cfg(feature = "commonssl")]
            "commonssl" => Some(Self::CommonSsl),
            #[cfg(feature = "commonssl")]
            "commonssl-strict" => Some(Self::CommonSslStrict),
            "tinyssl" => Some(Self::TinySsl),
            _ => None,
        }
    }

    /// The name `from_name` accepts.
    pub fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "commonssl")]
            Self::CommonSsl => "commonssl",
            #[cfg(feature = "commonssl")]
            Self::CommonSslStrict => "commonssl-strict",
            Self::TinySsl => "tinyssl",
        }
    }

    pub(crate) fn cipher_suites(self) -> &'static [SupportedCipherSuite] {
        match self {
            #[cfg(feature = "commonssl")]
            Self::CommonSsl | Self::CommonSslStrict => &COMMON_SUITES,
            Self::TinySsl => &TINY_SUITES,
        }
    }

    pub(crate) fn kx_groups(self) -> &'static [&'static dyn SupportedKxGroup] {
        match self {
            #[cfg(feature = "commonssl")]
            Self::CommonSsl => &COMMON_GROUPS,
            #[cfg(feature = "commonssl")]
            Self::CommonSslStrict => &STRICT_GROUPS,
            Self::TinySsl => &STRICT_GROUPS,
        }
    }

    pub(crate) fn allows_ml_dsa_65(self) -> bool {
        #[cfg(feature = "commonssl")]
        return self == Self::CommonSsl;
        #[cfg(not(feature = "commonssl"))]
        false
    }
}

#[cfg(feature = "commonssl")]
static COMMON_SUITES: [SupportedCipherSuite; 2] = [
    SupportedCipherSuite::Tls13(&suites::TLS13_AES_256_GCM_SHA384),
    SupportedCipherSuite::Tls13(&suites::TLS13_CHACHA20_POLY1305_SHA256),
];
static TINY_SUITES: [SupportedCipherSuite; 1] = [SupportedCipherSuite::Tls13(
    &suites::TLS13_AES_256_GCM_SHA384,
)];
#[cfg(feature = "commonssl")]
static COMMON_GROUPS: [&dyn SupportedKxGroup; 4] = [
    &kx::X25519MLKEM768,
    &kx::SECP384R1MLKEM1024,
    &kx::MLKEM1024,
    &kx::MLKEM768,
];
static STRICT_GROUPS: [&dyn SupportedKxGroup; 2] = [&kx::SECP384R1MLKEM1024, &kx::MLKEM1024];

/// The rustls provider for `profile`.
pub fn provider(profile: Profile) -> CryptoProvider {
    CryptoProvider {
        cipher_suites: profile.cipher_suites().to_vec(),
        kx_groups: profile.kx_groups().to_vec(),
        signature_verification_algorithms: verify::algorithms(profile),
        secure_random: &rng::Rng,
        key_provider: sign::key_provider(profile),
    }
}

/// [`provider`] for CommonSSL.
#[cfg(feature = "commonssl")]
pub fn commonssl() -> CryptoProvider {
    provider(Profile::CommonSsl)
}

/// [`provider`] for TinySSL.
pub fn tinyssl() -> CryptoProvider {
    provider(Profile::TinySsl)
}

/// One algorithm object per crate, built on first use. The constructors take no parameters (or only the
/// fixed `hash` of HMAC) and cannot fail for these inputs; a failure would be a build error of this
/// crate, so it stops with the constructor's message instead of continuing with a missing algorithm.
pub(crate) fn once<T: ?Sized>(
    cell: &'static OnceLock<Box<T>>,
    make: fn() -> nextssl_core::Result<Box<T>>,
    what: &'static str,
) -> &'static T {
    cell.get_or_init(|| match make() {
        Ok(v) => v,
        Err(e) => panic!("nextssl-tls: {what} constructor failed: {e}"),
    })
}
