#![no_main]
//! TLS 1.3 client (rustls with the NextSSL provider) fed arbitrary bytes as the server's flight, after it sent
//! its ClientHello: ServerHello parsing, the NextSSL decapsulation of an attacker-chosen key share (ML-KEM and the
//! hybrids), record decryption with the derived keys and the certificate/CertificateVerify path (ML-DSA verify of
//! attacker bytes) must return errors, never panic, hang or read out of bounds.
use libfuzzer_sys::fuzz_target;
use nextssl_tls::rustls::pki_types::ServerName;
use nextssl_tls::rustls::ClientConnection;

#[path = "../common/tls.rs"]
mod tls;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let Ok(name) = ServerName::try_from("localhost") else {
        return;
    };
    let Ok(mut c) = ClientConnection::new(tls::client_config(tls::profile(sel)), name) else {
        return;
    };
    let mut sink = Vec::new();
    while c.wants_write() {
        if c.write_tls(&mut sink).is_err() {
            return;
        }
    }
    for chunk in tls::chunks(rest) {
        let mut r = chunk;
        while !r.is_empty() {
            match c.read_tls(&mut r) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            if c.process_new_packets().is_err() {
                let _ = c.write_tls(&mut sink);
                return;
            }
        }
        while c.wants_write() {
            if c.write_tls(&mut sink).is_err() {
                return;
            }
        }
    }
});
