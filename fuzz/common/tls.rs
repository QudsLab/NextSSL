//! Shared set-up of the TLS fuzz targets (not a target itself: it lives outside `fuzz_targets/`, which
//! docker/test.sh lists as the targets to run). Configurations are built once per process; building them is
//! the slow part (ML-DSA key load) and is not what the targets exercise.
#![allow(dead_code)]

use std::sync::{Arc, OnceLock};

use nextssl_tls::rustls::pki_types::pem::PemObject;
use nextssl_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use nextssl_tls::rustls::{self, ClientConfig, RootCertStore, ServerConfig};
use nextssl_tls::{provider, Profile};

// The test PKI of crates/nextssl-tls (ML-DSA-87 server chain and CA; see tests/data/README.md).
const SERVER87_PEM: &[u8] = include_bytes!("../../crates/nextssl-tls/tests/data/server87.pem");
const SERVER87_KEY: &[u8] = include_bytes!("../../crates/nextssl-tls/tests/data/server87.key");
const CA87_PEM: &[u8] = include_bytes!("../../crates/nextssl-tls/tests/data/ca87.pem");

/// The three profiles; `sel` picks one.
pub const PROFILES: [&str; 3] = ["commonssl", "commonssl-strict", "tinyssl"];

pub fn profile(sel: u8) -> Profile {
    let name = PROFILES[usize::from(sel) % PROFILES.len()];
    Profile::from_name(name).expect("profile name from PROFILES")
}

fn index(p: Profile) -> usize {
    PROFILES
        .iter()
        .position(|n| *n == p.name())
        .expect("profile in PROFILES")
}

pub fn server_config(p: Profile) -> Arc<ServerConfig> {
    static CFG: [OnceLock<Arc<ServerConfig>>; 3] =
        [OnceLock::new(), OnceLock::new(), OnceLock::new()];
    CFG[index(p)]
        .get_or_init(|| {
            let chain = CertificateDer::pem_slice_iter(SERVER87_PEM)
                .collect::<Result<Vec<_>, _>>()
                .expect("test chain");
            let key = PrivateKeyDer::from_pem_slice(SERVER87_KEY).expect("test key");
            Arc::new(
                ServerConfig::builder_with_provider(Arc::new(provider(p)))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .expect("TLS 1.3")
                    .with_no_client_auth()
                    .with_single_cert(chain, key)
                    .expect("test certificate"),
            )
        })
        .clone()
}

pub fn client_config(p: Profile) -> Arc<ClientConfig> {
    static CFG: [OnceLock<Arc<ClientConfig>>; 3] =
        [OnceLock::new(), OnceLock::new(), OnceLock::new()];
    CFG[index(p)]
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from_pem_slice(CA87_PEM).expect("test CA"))
                .expect("test CA");
            Arc::new(
                ClientConfig::builder_with_provider(Arc::new(provider(p)))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .expect("TLS 1.3")
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        })
        .clone()
}

/// Splits fuzz input into records-sized chunks: one length byte per chunk, so the deframer sees records cut at
/// arbitrary points (partial headers, several records per read).
pub fn chunks(mut data: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    while let Some((&l, rest)) = data.split_first() {
        let l = (usize::from(l) * 33 + 1).min(rest.len());
        v.push(&rest[..l]);
        data = &rest[l..];
    }
    v
}
