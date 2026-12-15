//! TLS 1.3 connections behind the C ABI (`nextssl_tls_*`): crates/nextssl-tls, which is rustls with
//! the NextSSL provider.
//!
//! Sans-I/O: the caller moves bytes between its socket and the connection (`push` what arrived,
//! `pull` what to send) and plaintext with `write` / `read`. Any socket API, event loop or
//! WebAssembly host can drive it, and this layer never blocks. A configuration is shared by many
//! connections; a connection is taken out of the handle table while a call runs on it, so calls on
//! different connections never wait for each other.

use std::io::{Read, Write};
use std::sync::Arc;

use nextssl_core::Error;
use nextssl_tls::rustls::pki_types::pem::PemObject;
use nextssl_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use nextssl_tls::rustls::{
    self, ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
};
use nextssl_tls::{provider, Profile};

use crate::handles::{self, Obj};
use crate::ops::Fail;
use crate::{
    NEXTSSL_TLS_FAILED, NEXTSSL_TLS_HANDSHAKING, NEXTSSL_TLS_PEER_CLOSED, NEXTSSL_TLS_READABLE,
    NEXTSSL_TLS_WANTS_READ, NEXTSSL_TLS_WANTS_WRITE,
};

/// A live connection and the first fatal error it hit (kept for `info_json`).
pub struct TlsConn {
    conn: Connection,
    profile: Profile,
    error: Option<String>,
}

/// The profiles this build may use: a TinySSL-only build offers TinySSL alone.
fn profile(name: &str) -> Result<Profile, Fail> {
    match Profile::from_name(name) {
        Some(p) => Ok(p),
        // A profile that exists, but not in this product build (nextssl-tls without `commonssl`).
        None if matches!(name, "commonssl" | "commonssl-strict") => Err(Error::Unsupported.into()),
        None => Err(Error::ParamOutOfRange("profile").into()),
    }
}

fn certs(pem: &[u8], what: &'static str) -> Result<Vec<CertificateDer<'static>>, Fail> {
    let v = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::InvalidInput(what))?;
    if v.is_empty() {
        return Err(Error::InvalidInput(what).into());
    }
    Ok(v)
}

fn tls13(p: Profile) -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(provider(p))
}

pub fn client_config(profile_name: &str, roots_pem: &[u8]) -> Result<u64, Fail> {
    let p = profile(profile_name)?;
    let mut roots = RootCertStore::empty();
    for c in certs(roots_pem, "roots: no PEM certificate")? {
        roots
            .add(c)
            .map_err(|_| Error::InvalidInput("roots: certificate not usable as a trust anchor"))?;
    }
    let cfg = ClientConfig::builder_with_provider(tls13(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Backend("TLS 1.3 not offered by the provider"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    handles::insert(Obj::TlsClient(Arc::new(cfg), p))
}

pub fn server_config(profile_name: &str, chain_pem: &[u8], key_pem: &[u8]) -> Result<u64, Fail> {
    let p = profile(profile_name)?;
    let chain = certs(chain_pem, "chain: no PEM certificate")?;
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| Error::InvalidInput("key: no PEM private key"))?;
    let cfg = ServerConfig::builder_with_provider(tls13(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Backend("TLS 1.3 not offered by the provider"))?
        .with_no_client_auth()
        // Refuses a key outside the profile (classical, ML-DSA-65 in TinySSL, expanded-only) and a
        // key that does not match the certificate.
        .with_single_cert(chain, key)
        .map_err(|_| Error::InvalidInput("key: not usable with this certificate and profile"))?;
    handles::insert(Obj::TlsServer(Arc::new(cfg), p))
}

pub fn connect(config: u64, server_name: &str) -> Result<u64, Fail> {
    let (cfg, p) = handles::tls_client(config)?;
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| Error::InvalidInput("server_name"))?;
    let c = ClientConnection::new(cfg, name).map_err(|_| Error::Backend("TLS client start"))?;
    handles::insert(Obj::Tls(Box::new(TlsConn {
        conn: c.into(),
        profile: p,
        error: None,
    })))
}

pub fn accept(config: u64) -> Result<u64, Fail> {
    let (cfg, p) = handles::tls_server(config)?;
    let c = ServerConnection::new(cfg).map_err(|_| Error::Backend("TLS server start"))?;
    handles::insert(Obj::Tls(Box::new(TlsConn {
        conn: c.into(),
        profile: p,
        error: None,
    })))
}

fn with_conn<T>(id: u64, f: impl FnOnce(&mut TlsConn) -> Result<T, Fail>) -> Result<T, Fail> {
    let mut c = handles::remove_tls(id)?;
    let r = f(&mut c);
    handles::restore(id, Obj::Tls(c))?;
    r
}

const FAILED: Error =
    Error::ProtocolAborted("TLS connection failed (details: nextssl_tls_info_json)");

/// Feeds bytes that arrived from the peer. Returns how many were taken: fewer than given only when
/// the connection holds 16 KiB of unread plaintext (read it, then push the rest).
pub fn push(id: u64, data: &[u8]) -> Result<usize, Fail> {
    with_conn(id, |c| {
        if c.error.is_some() {
            return Err(FAILED.into());
        }
        let mut rest = data;
        while !rest.is_empty() {
            let before = rest.len();
            match c.conn.read_tls(&mut rest) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            debug_assert!(rest.len() < before);
            if let Err(e) = c.conn.process_new_packets() {
                // rustls has queued the alert for the peer: `pull` still sends it.
                c.error = Some(e.to_string());
                return Err(FAILED.into());
            }
        }
        Ok(data.len() - rest.len())
    })
}

/// Bytes to send to the peer, up to `out.len()`; the rest stays queued for the next call.
pub fn pull(id: u64, out: &mut [u8]) -> Result<usize, Fail> {
    with_conn(id, |c| {
        let mut w: &mut [u8] = out;
        let mut n = 0;
        while c.conn.wants_write() && !w.is_empty() {
            match c.conn.write_tls(&mut w) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(_) => return Err(Error::Backend("TLS output").into()),
            }
        }
        Ok(n)
    })
}

/// Plaintext for the peer. Returns how much was taken (rustls holds at most 64 KiB unsent).
pub fn write(id: u64, data: &[u8]) -> Result<usize, Fail> {
    with_conn(id, |c| {
        if c.error.is_some() {
            return Err(FAILED.into());
        }
        c.conn
            .writer()
            .write(data)
            .map_err(|_| Error::ProtocolAborted("TLS connection closed for writing").into())
    })
}

/// Plaintext from the peer, up to `out.len()`. 0 means none yet (or the peer closed: see `state`).
pub fn read(id: u64, out: &mut [u8]) -> Result<usize, Fail> {
    with_conn(id, |c| match c.conn.reader().read(out) {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(0),
        // UnexpectedEof: the peer closed the transport without close_notify (truncation attack
        // or a crash); never reported as a clean end.
        Err(_) => Err(Error::ProtocolAborted("peer closed without close_notify").into()),
    })
}

/// Queues close_notify; `pull` sends it.
pub fn close(id: u64) -> Result<(), Fail> {
    with_conn(id, |c| {
        c.conn.send_close_notify();
        Ok(())
    })
}

pub fn state(id: u64) -> Result<u32, Fail> {
    with_conn(id, |c| {
        let mut f = 0;
        if c.conn.is_handshaking() {
            f |= NEXTSSL_TLS_HANDSHAKING;
        }
        if c.conn.wants_write() {
            f |= NEXTSSL_TLS_WANTS_WRITE;
        }
        if c.conn.wants_read() {
            f |= NEXTSSL_TLS_WANTS_READ;
        }
        if c.error.is_some() {
            f |= NEXTSSL_TLS_FAILED;
        } else if let Ok(io) = c.conn.process_new_packets() {
            if io.plaintext_bytes_to_read() > 0 {
                f |= NEXTSSL_TLS_READABLE;
            }
            if io.peer_has_closed() {
                f |= NEXTSSL_TLS_PEER_CLOSED;
            }
        }
        Ok(f)
    })
}

fn jstr(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for ch in s.chars() {
        match ch {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn opt(s: Option<String>) -> String {
    s.map(|v| jstr(&v)).unwrap_or_else(|| "null".into())
}

/// `{"profile","version","suite","group","handshaking","error"}`; unknown values are null.
pub fn info_json(id: u64) -> Result<Vec<u8>, Fail> {
    with_conn(id, |c| {
        let version = c.conn.protocol_version().map(|v| format!("{v:?}"));
        let suite = c
            .conn
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite()));
        let group = c
            .conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()));
        Ok(format!(
            "{{\"profile\":{},\"version\":{},\"suite\":{},\"group\":{},\"handshaking\":{},\"error\":{}}}",
            jstr(c.profile.name()),
            opt(version),
            opt(suite),
            opt(group),
            c.conn.is_handshaking(),
            opt(c.error.clone())
        )
        .into_bytes())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(name: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../nextssl-tls/tests/data")
                .join(name),
        )
        .unwrap()
    }

    /// Moves bytes both ways until both sides are quiet.
    fn pump(a: u64, b: u64) {
        let mut buf = vec![0u8; 3000]; // smaller than a record: exercises partial pulls
        for _ in 0..200 {
            let mut moved = false;
            for (from, to) in [(a, b), (b, a)] {
                let n = pull(from, &mut buf).unwrap();
                if n > 0 {
                    moved = true;
                    let mut off = 0;
                    while off < n {
                        off += push(to, &buf[off..n]).unwrap();
                    }
                }
            }
            if !moved {
                return;
            }
        }
        panic!("did not settle");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ML-DSA/ML-KEM/AES-GCM use SIMD and inline asm, which Miri cannot run; native and asan layers run it"
    )]
    fn handshake_and_data_through_the_handle_api() {
        for (p, n) in [("commonssl", 87), ("commonssl", 65), ("tinyssl", 87)] {
            let cc = client_config(p, &data(&format!("ca{n}.pem"))).unwrap();
            let sc = server_config(
                p,
                &data(&format!("server{n}.pem")),
                &data(&format!("server{n}.key")),
            )
            .unwrap();
            let c = connect(cc, "localhost").unwrap();
            let s = accept(sc).unwrap();
            assert_ne!(state(c).unwrap() & NEXTSSL_TLS_HANDSHAKING, 0);
            pump(c, s);
            assert_eq!(state(c).unwrap() & NEXTSSL_TLS_HANDSHAKING, 0);
            let info = String::from_utf8(info_json(c).unwrap()).unwrap();
            assert!(info.contains("\"version\":\"TLSv1_3\""), "{info}");
            assert!(info.contains("\"error\":null"), "{info}");

            assert_eq!(write(c, b"hello server").unwrap(), 12);
            pump(c, s);
            assert_ne!(state(s).unwrap() & NEXTSSL_TLS_READABLE, 0);
            let mut out = [0u8; 64];
            let k = read(s, &mut out).unwrap();
            assert_eq!(&out[..k], b"hello server");
            assert_eq!(read(s, &mut out).unwrap(), 0);

            close(s).unwrap();
            pump(c, s);
            assert_ne!(state(c).unwrap() & NEXTSSL_TLS_PEER_CLOSED, 0);
            for h in [c, s] {
                assert!(handles::remove_tls(h).is_ok());
            }
            for h in [cc, sc] {
                handles::remove_tls_config(h).unwrap();
            }
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ML-DSA/ML-KEM/AES-GCM use SIMD and inline asm, which Miri cannot run; native and asan layers run it"
    )]
    fn bad_inputs_are_explicit_errors() {
        let code = |r: Result<u64, Fail>| r.err().map(|e| e.code());
        assert_eq!(code(client_config("nope", &data("ca87.pem"))), Some(7));
        assert_eq!(code(client_config("commonssl", b"not pem")), Some(9));
        // ML-DSA-65 key in TinySSL.
        assert_eq!(
            code(server_config(
                "tinyssl",
                &data("server65.pem"),
                &data("server65.key")
            )),
            Some(9)
        );
        // Key that does not belong to the certificate.
        assert_eq!(
            code(server_config(
                "commonssl",
                &data("server87.pem"),
                &data("ca87.pem")
            )),
            Some(9)
        );
        let cc = client_config("commonssl", &data("ca87.pem")).unwrap();
        assert_eq!(code(connect(cc, "")), Some(9));
        assert_eq!(code(accept(cc)), Some(crate::NEXTSSL_ERR_BAD_HANDLE));
        handles::remove_tls_config(cc).unwrap();
        assert_eq!(
            pull(cc, &mut [0u8; 8]).err().map(|e| e.code()),
            Some(crate::NEXTSSL_ERR_BAD_HANDLE)
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ML-DSA/ML-KEM/AES-GCM use SIMD and inline asm, which Miri cannot run; native and asan layers run it"
    )]
    fn wrong_trust_anchor_fails_and_reports() {
        let cc = client_config("commonssl", &data("ca65.pem")).unwrap();
        let sc = server_config("commonssl", &data("server87.pem"), &data("server87.key")).unwrap();
        let c = connect(cc, "localhost").unwrap();
        let s = accept(sc).unwrap();
        let mut buf = vec![0u8; 65536];
        let mut failed = false;
        for _ in 0..10 {
            for (from, to) in [(c, s), (s, c)] {
                let n = pull(from, &mut buf).unwrap();
                if n > 0 && push(to, &buf[..n]).is_err() {
                    failed = true;
                }
            }
        }
        assert!(failed);
        assert_ne!(state(c).unwrap() & NEXTSSL_TLS_FAILED, 0);
        let info = String::from_utf8(info_json(c).unwrap()).unwrap();
        assert!(!info.contains("\"error\":null"), "{info}");
    }
}
