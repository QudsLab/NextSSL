//! `Profile::Compat` against OpenSSL `s_server`: every classical group with every classical certificate type.
//!
//! Runs only when `NEXTSSL_OPENSSL` names an `openssl` 3.x binary (it also makes the throw-away keys and certificates);
//! without it the test returns at once and says so.

#![cfg(feature = "compat")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use nextssl_tls::rustls::pki_types::pem::PemObject;
use nextssl_tls::rustls::pki_types::{CertificateDer, ServerName};
use nextssl_tls::rustls::{self, ClientConfig, NamedGroup, RootCertStore};
use nextssl_tls::{provider, Profile};

struct Reap(Child);
impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run(o: &str, dir: &Path, args: &[&str]) {
    let r = Command::new(o)
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        r.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&r.stderr)
    );
}

/// A CA and a server certificate for `localhost` in `dir`. `key`: genpkey arguments; `sig`: x509 signing options.
fn make_chain(o: &str, dir: &Path, key: &[&str], sig: &[&str]) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("ee.cnf"),
        "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\n",
    )
    .unwrap();
    for n in ["ca.key", "s.key"] {
        run(o, dir, &[&["genpkey", "-out", n], key].concat());
    }
    let ca = [
        "req",
        "-x509",
        "-new",
        "-key",
        "ca.key",
        "-subj",
        "/CN=test CA",
        "-days",
        "2",
        "-out",
        "ca.pem",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
    ];
    run(o, dir, &[&ca, sig].concat());
    run(
        o,
        dir,
        &[
            "req",
            "-new",
            "-key",
            "s.key",
            "-subj",
            "/CN=localhost",
            "-out",
            "s.csr",
        ],
    );
    let leaf = [
        "x509", "-req", "-in", "s.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "2", "-out",
        "s.pem", "-extfile", "ee.cnf",
    ];
    run(o, dir, &[&leaf, sig].concat());
}

fn connect(
    o: &str,
    dir: &Path,
    group: Option<(&str, NamedGroup)>,
    profile: Profile,
) -> Result<String, String> {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut cmd = Command::new(o);
    cmd.current_dir(dir)
        .args(["s_server", "-accept", &format!("127.0.0.1:{port}")])
        .args(["-tls1_3", "-naccept", "1", "-www", "-cert", "s.pem"])
        .args(["-key", "s.key", "-groups", group.map_or("X25519", |g| g.0)])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = Reap(cmd.spawn().expect("spawn openssl s_server"));
    let mut out = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    while !line.contains("ACCEPT") {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "s_server stopped");
    }
    // Keep reading so the server never blocks on a full pipe.
    std::thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(dir.join("ca.pem")).unwrap())
        .unwrap();
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider(profile)))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut conn =
        rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
            .unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut page = Vec::new();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET / HTTP/1.0\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let r = tls.read_to_end(&mut page);
    let page = String::from_utf8_lossy(&page).into_owned();
    if !page.contains("TLSv1.3") {
        return Err(format!("{r:?} {page}"));
    }
    if let Some((_, want)) = group {
        assert_eq!(conn.negotiated_key_exchange_group().unwrap().name(), want);
    }
    Ok(page)
}

#[test]
fn classical_groups_and_certificates() {
    let Some(o) = std::env::var("NEXTSSL_OPENSSL")
        .ok()
        .filter(|s| !s.is_empty())
    else {
        eprintln!("NEXTSSL_OPENSSL not set: compat interop skipped");
        return;
    };
    let p256: &[&str] = &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"];
    let p384: &[&str] = &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"];
    let rsa = |bits: &'static str| ["-algorithm", "RSA", "-pkeyopt", bits];
    let (r2, r3, r4) = (
        rsa("rsa_keygen_bits:2048"),
        rsa("rsa_keygen_bits:3072"),
        rsa("rsa_keygen_bits:4096"),
    );
    let pss: &[&str] = &[
        "-sha256",
        "-sigopt",
        "rsa_padding_mode:pss",
        "-sigopt",
        "rsa_pss_saltlen:32",
    ];
    let certs: [(&str, &[&str], &[&str]); 7] = [
        ("p256", p256, &["-sha256"]),
        ("p384", p384, &["-sha384"]),
        ("ed25519", &["-algorithm", "ED25519"], &[]),
        ("rsa2048", &r2, &["-sha256"]),
        ("rsa3072", &r3, &["-sha256"]),
        ("rsa4096", &r4, &["-sha256"]),
        ("rsa2048-pss", &r2, pss),
    ];
    let groups = [
        ("X25519", NamedGroup::X25519),
        ("P-256", NamedGroup::secp256r1),
        ("P-384", NamedGroup::secp384r1),
        ("X25519MLKEM768", NamedGroup::X25519MLKEM768),
    ];
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("compat");
    for (name, key, sig) in certs {
        let dir = root.join(name);
        make_chain(&o, &dir, key, sig);
        for g in groups {
            connect(&o, &dir, Some(g), Profile::Compat)
                .unwrap_or_else(|e| panic!("{name} {}: {e}", g.0));
        }
    }
    // The other direction of the promise: the profiles never accept a classical server.
    for p in [Profile::CommonSsl, Profile::TinySsl] {
        assert!(connect(&o, &root.join("p256"), None, p).is_err(), "{p:?}");
    }
    // A combination that is not supported is an error, not a fallback.
    let dir = root.join("rsa-sha512");
    make_chain(&o, &dir, &r2, &["-sha512"]);
    assert!(connect(&o, &dir, None, Profile::Compat).is_err());
}
