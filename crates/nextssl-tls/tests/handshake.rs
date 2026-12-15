//! In-memory TLS 1.3 handshakes between our client and our server, for every profile and group, and
//! the refusals each profile must make.

use std::path::PathBuf;
use std::sync::Arc;

use nextssl_tls::rustls::pki_types::pem::PemObject;
use nextssl_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use nextssl_tls::rustls::{
    self, CipherSuite, ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig,
    ServerConnection,
};
use nextssl_tls::{provider, Profile};

fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn chain(n: u32) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(data(&format!("server{n}.pem")))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn key(n: u32) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_file(data(&format!("server{n}.key"))).unwrap()
}

fn prov(profile: Profile, group: Option<NamedGroup>) -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = provider(profile);
    if let Some(g) = group {
        p.kx_groups.retain(|k| k.name() == g);
        assert_eq!(p.kx_groups.len(), 1, "{g:?} not in {profile:?}");
    }
    Arc::new(p)
}

fn client(profile: Profile, group: Option<NamedGroup>, ca: u32) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(data(&format!("ca{ca}.pem"))).unwrap())
        .unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(prov(profile, group))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn server(profile: Profile, n: u32) -> Result<Arc<ServerConfig>, rustls::Error> {
    Ok(Arc::new(
        ServerConfig::builder_with_provider(prov(profile, None))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(chain(n), key(n))?,
    ))
}

/// Moves records both ways until neither side has anything to send.
fn pump(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<(), rustls::Error> {
    for _ in 0..32 {
        let mut a = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut a).unwrap();
        }
        let mut r = &a[..];
        while !r.is_empty() {
            s.read_tls(&mut r).unwrap();
            s.process_new_packets()?;
        }
        let mut b = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut b).unwrap();
        }
        let mut r = &b[..];
        while !r.is_empty() {
            c.read_tls(&mut r).unwrap();
            c.process_new_packets()?;
        }
        if a.is_empty() && b.is_empty() {
            return Ok(());
        }
    }
    panic!("handshake did not settle");
}

fn connect(
    cc: Arc<ClientConfig>,
    sc: Arc<ServerConfig>,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let mut c = ClientConnection::new(cc, ServerName::try_from("localhost").unwrap())?;
    let mut s = ServerConnection::new(sc)?;
    pump(&mut c, &mut s)?;
    Ok((c, s))
}

fn read_all(r: &mut dyn std::io::Read) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("{e}"),
        }
    }
    out
}

fn round_trip(profile: Profile, group: NamedGroup, cert: u32) {
    let (mut c, mut s) = connect(
        client(profile, Some(group), cert),
        server(profile, cert).unwrap(),
    )
    .unwrap_or_else(|e| panic!("{profile:?} {group:?} ML-DSA-{cert}: {e}"));
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), group);
    assert_eq!(s.negotiated_key_exchange_group().unwrap().name(), group);
    assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));

    use std::io::Write;
    // 70 kB in pieces: rustls holds at most 16 KiB of unread received plaintext.
    let big: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
    c.writer().write_all(b"ping from client").unwrap();
    let mut got = Vec::new();
    for piece in big.chunks(8_000) {
        c.writer().write_all(piece).unwrap();
        pump(&mut c, &mut s).unwrap();
        got.extend(read_all(&mut s.reader()));
    }
    s.writer().write_all(b"pong from server").unwrap();
    pump(&mut c, &mut s).unwrap();
    assert_eq!(&got[..16], b"ping from client");
    assert_eq!(&got[16..], &big[..]);
    assert_eq!(read_all(&mut c.reader()), b"pong from server");
}

#[cfg(feature = "commonssl")]
const COMMON_GROUPS: [NamedGroup; 4] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp384r1MLKEM1024,
    NamedGroup::MLKEM1024,
    NamedGroup::MLKEM768,
];
const STRICT_GROUPS: [NamedGroup; 2] = [NamedGroup::secp384r1MLKEM1024, NamedGroup::MLKEM1024];

#[test]
#[cfg(feature = "commonssl")]
fn commonssl_every_group_both_certs() {
    for g in COMMON_GROUPS {
        round_trip(Profile::CommonSsl, g, 87);
        round_trip(Profile::CommonSsl, g, 65);
    }
}

#[test]
fn strict_profiles_every_group() {
    for g in STRICT_GROUPS {
        #[cfg(feature = "commonssl")]
        round_trip(Profile::CommonSslStrict, g, 87);
        round_trip(Profile::TinySsl, g, 87);
    }
}

#[test]
fn cipher_suites() {
    let want = CipherSuite::TLS13_AES_256_GCM_SHA384;
    let profiles = [
        #[cfg(feature = "commonssl")]
        Profile::CommonSsl,
        Profile::TinySsl,
    ];
    for profile in profiles.iter().copied() {
        let (c, _) = connect(client(profile, None, 87), server(profile, 87).unwrap()).unwrap();
        assert_eq!(c.negotiated_cipher_suite().unwrap().suite(), want);
    }
}

/// ChaCha20-Poly1305 when the client offers only it.
#[test]
#[cfg(feature = "commonssl")]
fn chacha_when_offered_alone() {
    let mut p = provider(Profile::CommonSsl);
    p.cipher_suites
        .retain(|s| s.suite() == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(data("ca87.pem")).unwrap())
        .unwrap();
    let cc = ClientConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let (c, _) = connect(Arc::new(cc), server(Profile::CommonSsl, 87).unwrap()).unwrap();
    assert_eq!(
        c.negotiated_cipher_suite().unwrap().suite(),
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    );
}

#[test]
fn tinyssl_refuses_ml_dsa_65_key() {
    let e = server(Profile::TinySsl, 65).unwrap_err();
    assert!(format!("{e}").contains("ML-DSA-65"), "{e}");
}

#[test]
#[cfg(feature = "commonssl")]
fn tinyssl_client_refuses_ml_dsa_65_server() {
    let r = connect(
        client(Profile::TinySsl, None, 65),
        server(Profile::CommonSsl, 65).unwrap(),
    );
    assert!(r.is_err());
}

#[test]
#[cfg(feature = "commonssl")]
fn no_common_group_fails() {
    let r = connect(
        client(Profile::CommonSsl, Some(NamedGroup::X25519MLKEM768), 87),
        server(Profile::TinySsl, 87).unwrap(),
    );
    assert!(r.is_err());
}

#[test]
fn wrong_ca_fails() {
    let r = connect(
        client(Profile::TinySsl, None, 65),
        server(Profile::TinySsl, 87).unwrap(),
    );
    assert!(r.is_err());
}

#[test]
fn tampered_record_is_rejected() {
    use std::io::Write;
    let (mut c, mut s) = connect(
        client(Profile::TinySsl, None, 87),
        server(Profile::TinySsl, 87).unwrap(),
    )
    .unwrap();
    c.writer().write_all(b"secret").unwrap();
    let mut rec = Vec::new();
    while c.wants_write() {
        c.write_tls(&mut rec).unwrap();
    }
    let last = rec.len() - 1;
    rec[last] ^= 1; // flip a tag bit
    let mut r = &rec[..];
    s.read_tls(&mut r).unwrap();
    assert!(s.process_new_packets().is_err());
}

#[test]
fn rejects_classical_private_key() {
    // A PKCS#8 Ed25519 key (RFC 8410 example): not ML-DSA, so it must be refused, not used.
    let ed25519 = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----\n";
    let k = PrivateKeyDer::from_pem_slice(ed25519.as_bytes()).unwrap();
    let e = provider(Profile::TinySsl)
        .key_provider
        .load_private_key(k)
        .unwrap_err();
    assert!(format!("{e}").contains("ML-DSA"), "{e}");
}
