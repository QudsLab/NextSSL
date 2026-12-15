//! Interop with OpenSSL 3.5+ over real TCP, both directions, every group of each profile.
//!
//! Runs only when `NEXTSSL_OPENSSL` names an `openssl` 3.5+ binary (ML-KEM groups and ML-DSA
//! certificates need 3.5); without it every test returns at once and says so.
//!
//!     NEXTSSL_OPENSSL=/usr/bin/openssl cargo test -p nextssl-tls --test openssl_interop

#![cfg(feature = "commonssl")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use nextssl_tls::rustls::pki_types::pem::PemObject;
use nextssl_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use nextssl_tls::rustls::{self, ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use nextssl_tls::{provider, Profile};

fn openssl() -> Option<String> {
    let o = std::env::var("NEXTSSL_OPENSSL")
        .ok()
        .filter(|s| !s.is_empty());
    if o.is_none() {
        eprintln!("NEXTSSL_OPENSSL not set: OpenSSL interop skipped");
    }
    o
}

fn data(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

/// OpenSSL's spelling of the group.
fn ossl_group(g: NamedGroup) -> &'static str {
    match g {
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768",
        NamedGroup::secp384r1MLKEM1024 => "SecP384r1MLKEM1024",
        NamedGroup::MLKEM1024 => "MLKEM1024",
        NamedGroup::MLKEM768 => "MLKEM768",
        _ => unreachable!(),
    }
}

fn cases() -> Vec<(Profile, NamedGroup, u32)> {
    let mut v = Vec::new();
    for g in [
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp384r1MLKEM1024,
        NamedGroup::MLKEM1024,
        NamedGroup::MLKEM768,
    ] {
        v.push((Profile::CommonSsl, g, 87));
    }
    v.push((Profile::CommonSsl, NamedGroup::X25519MLKEM768, 65));
    for g in [NamedGroup::secp384r1MLKEM1024, NamedGroup::MLKEM1024] {
        v.push((Profile::TinySsl, g, 87));
    }
    v
}

fn prov(profile: Profile, group: NamedGroup) -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = provider(profile);
    p.kx_groups.retain(|k| k.name() == group);
    Arc::new(p)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Kills the child when dropped, so a failed assertion never leaves an openssl process behind.
struct Reap(Child);
impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Collects a child's output on a thread; `wait_for` returns once `needle` appeared or time ran out.
fn collect(r: impl Read + Send + 'static) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(r).lines() {
            match line {
                Ok(l) => {
                    if tx.send(l).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    rx
}

fn wait_for(rx: &mpsc::Receiver<String>, all: &mut String, needle: &str, secs: u64) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while !all.contains(needle) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        match rx.recv_timeout(left) {
            Ok(l) => {
                all.push_str(&l);
                all.push('\n');
            }
            Err(_) => return all.contains(needle),
        }
    }
    true
}

#[test]
fn nextssl_client_to_openssl_server() {
    let Some(o) = openssl() else { return };
    for (profile, group, n) in cases() {
        let port = free_port();
        let mut cmd = Command::new(&o);
        cmd.args(["s_server", "-accept"])
            .arg(format!("127.0.0.1:{port}"))
            .args([
                "-tls1_3",
                "-naccept",
                "1",
                "-www",
                "-groups",
                ossl_group(group),
            ])
            .args(["-cert", &data(&format!("server{n}.pem"))])
            .args(["-key", &data(&format!("server{n}.key"))])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = Reap(cmd.spawn().expect("spawn openssl s_server"));
        let out = collect(child.0.stdout.take().unwrap());
        let mut log = String::new();
        assert!(
            wait_for(&out, &mut log, "ACCEPT", 20),
            "s_server did not start: {log}"
        );

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(data(&format!("ca{n}.pem"))).unwrap())
            .unwrap();
        let cfg = ClientConfig::builder_with_provider(prov(profile, group))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(
            Arc::new(cfg),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        tls.write_all(b"GET / HTTP/1.0\r\n\r\n")
            .unwrap_or_else(|e| panic!("{profile:?} {group:?} ML-DSA-{n}: {e}"));
        let mut page = Vec::new();
        // -www closes after the page; a missing close_notify would be an error here.
        let r = tls.read_to_end(&mut page);
        let page = String::from_utf8_lossy(&page);
        assert!(
            r.is_ok() || page.contains("TLSv1.3"),
            "{profile:?} {group:?}: {r:?} {page}"
        );
        assert!(page.contains("TLSv1.3"), "{profile:?} {group:?}: {page}");
        assert_eq!(conn.negotiated_key_exchange_group().unwrap().name(), group);
        eprintln!("ok: nextssl client -> openssl s_server, {profile:?} {group:?} ML-DSA-{n}");
    }
}

#[test]
fn openssl_client_to_nextssl_server() {
    let Some(o) = openssl() else { return };
    for (profile, group, n) in cases() {
        let chain = CertificateDer::pem_file_iter(data(&format!("server{n}.pem")))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(data(&format!("server{n}.key"))).unwrap();
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(prov(profile, group))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || -> Result<(String, NamedGroup), String> {
            let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
            sock.set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            let mut conn = rustls::ServerConnection::new(cfg).map_err(|e| e.to_string())?;
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            tls.write_all(b"pong from nextssl\n")
                .map_err(|e| e.to_string())?;
            tls.flush().map_err(|e| e.to_string())?;
            let mut got = Vec::new();
            let mut buf = [0u8; 256];
            while !got.ends_with(b"ping\n") {
                let k = tls.read(&mut buf).map_err(|e| e.to_string())?;
                if k == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..k]);
            }
            let g = conn.negotiated_key_exchange_group().unwrap().name();
            conn.send_close_notify();
            let _ = conn.complete_io(&mut sock);
            Ok((String::from_utf8_lossy(&got).into_owned(), g))
        });

        let mut cmd = Command::new(&o);
        cmd.args(["s_client", "-connect"])
            .arg(format!("127.0.0.1:{port}"))
            .args(["-tls1_3", "-brief", "-servername", "localhost"])
            .args(["-groups", ossl_group(group), "-verify_return_error"])
            .args(["-CAfile", &data(&format!("ca{n}.pem"))])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = Reap(cmd.spawn().expect("spawn openssl s_client"));
        let mut stdin = child.0.stdin.take().unwrap();
        let out = collect(child.0.stdout.take().unwrap());
        let err = collect(child.0.stderr.take().unwrap());
        let mut log = String::new();
        assert!(
            wait_for(&out, &mut log, "pong from nextssl", 30),
            "{profile:?} {group:?}: no pong: {log}"
        );
        stdin.write_all(b"ping\n").unwrap();
        stdin.flush().unwrap();
        let (got, g) = srv
            .join()
            .unwrap()
            .unwrap_or_else(|e| panic!("{profile:?} {group:?}: {e}"));
        assert_eq!(got, "ping\n");
        assert_eq!(g, group);
        drop(stdin);
        let _ = child.0.wait();
        let mut elog = String::new();
        while let Ok(l) = err.try_recv() {
            elog.push_str(&l);
            elog.push('\n');
        }
        // -brief prints the verification result and the group on stderr.
        assert!(
            elog.contains("Verification: OK"),
            "{profile:?} {group:?}: {elog}"
        );
        assert!(
            elog.contains(ossl_group(group)),
            "{profile:?} {group:?}: {elog}"
        );
        eprintln!("ok: openssl s_client -> nextssl server, {profile:?} {group:?} ML-DSA-{n}");
    }
}
