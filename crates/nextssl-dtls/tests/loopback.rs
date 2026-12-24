//! In-process DTLS loopback over 127.0.0.1 UDP: handshake, then one application record each way.
//! Test certificates: tests/data/*.der (self-signed ECDSA P-256, generated once with `openssl req -x509`,
//! keys as unencrypted PKCS#8 DER; test-only, not secret).

// WASI preview 1 cannot bind a socket.
#![cfg(not(target_family = "wasm"))]

use std::net::UdpSocket;
use std::thread;
use std::time::Duration;

use nextssl_dtls::{Endpoint, Error, Identity, Version};

const SERVER_CERT: &[u8] = include_bytes!("data/server.crt.der");
const SERVER_KEY: &[u8] = include_bytes!("data/server.key.der");
const CLIENT_CERT: &[u8] = include_bytes!("data/client.crt.der");
const CLIENT_KEY: &[u8] = include_bytes!("data/client.key.der");

const TIMEOUT: Duration = Duration::from_secs(20);

fn identity(cert: &[u8], key: &[u8]) -> Identity {
    Identity {
        certificate_der: cert.to_vec(),
        private_key_pkcs8_der: key.to_vec(),
    }
}

fn round_trip(version: Version) {
    let server_sock = UdpSocket::bind("127.0.0.1:0").expect("bind server");
    let server_addr = server_sock.local_addr().expect("server addr");
    let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client");
    let client_addr = client_sock.local_addr().expect("client addr");

    let server = thread::spawn(move || {
        let mut ep = Endpoint::server(
            server_sock,
            version,
            identity(SERVER_CERT, SERVER_KEY),
            CLIENT_CERT.to_vec(),
        )
        .expect("server endpoint");
        ep.handshake(TIMEOUT).expect("server handshake");
        assert_eq!(ep.peer_addr(), Some(client_addr));
        let got = ep.recv(TIMEOUT).expect("server recv");
        assert_eq!(got, b"ping from client");
        ep.send(b"pong from server").expect("server send");
        // Keep the association alive until the client has read the reply (it may need a retransmission).
        let _ = ep.recv(Duration::from_millis(500));
    });

    let mut client = Endpoint::client(
        client_sock,
        server_addr,
        version,
        identity(CLIENT_CERT, CLIENT_KEY),
        SERVER_CERT.to_vec(),
    )
    .expect("client endpoint");
    client.handshake(TIMEOUT).expect("client handshake");
    assert!(client.is_connected());
    client.send(b"ping from client").expect("client send");
    let got = client.recv(TIMEOUT).expect("client recv");
    assert_eq!(got, b"pong from server");

    server.join().expect("server thread");
}

#[test]
fn dtls12_loopback() {
    round_trip(Version::Dtls12);
}

#[test]
fn dtls13_loopback() {
    round_trip(Version::Dtls13);
}

/// A client that pins a different certificate must refuse the server.
#[test]
fn wrong_pin_is_refused() {
    for version in [Version::Dtls12, Version::Dtls13] {
        let server_sock = UdpSocket::bind("127.0.0.1:0").expect("bind server");
        let server_addr = server_sock.local_addr().expect("server addr");
        let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client");

        let server = thread::spawn(move || {
            let mut ep = Endpoint::server(
                server_sock,
                version,
                identity(SERVER_CERT, SERVER_KEY),
                CLIENT_CERT.to_vec(),
            )
            .expect("server endpoint");
            // The client aborts, so the server times out or gets an alert; either is fine here.
            let _ = ep.handshake(Duration::from_secs(3));
        });

        let mut client = Endpoint::client(
            client_sock,
            server_addr,
            version,
            identity(CLIENT_CERT, CLIENT_KEY),
            CLIENT_CERT.to_vec(), // wrong pin: the server presents SERVER_CERT
        )
        .expect("client endpoint");
        match client.handshake(TIMEOUT) {
            Err(Error::PeerCertificateMismatch) => {}
            other => panic!("{version:?}: expected PeerCertificateMismatch, got {other:?}"),
        }
        server.join().expect("server thread");
    }
}

#[test]
fn empty_arguments_are_refused() {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let r = Endpoint::server(
        sock,
        Version::Dtls13,
        identity(SERVER_CERT, SERVER_KEY),
        Vec::new(),
    );
    assert!(matches!(r, Err(Error::InvalidArgument(_))));
}
