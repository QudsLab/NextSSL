#![no_main]
//! TLS 1.3 server (rustls with the NextSSL provider) fed arbitrary bytes as if they came from a client: the
//! deframer, the handshake parser and, past the ClientHello, the NextSSL key exchange (ML-KEM / hybrid encapsulation
//! of an attacker-chosen key share) must return errors, never panic, hang or read out of bounds.
use libfuzzer_sys::fuzz_target;
use nextssl_tls::rustls::ServerConnection;

#[path = "../common/tls.rs"]
mod tls;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let Ok(mut s) = ServerConnection::new(tls::server_config(tls::profile(sel))) else {
        return;
    };
    for chunk in tls::chunks(rest) {
        let mut r = chunk;
        while !r.is_empty() {
            match s.read_tls(&mut r) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            if s.process_new_packets().is_err() {
                // the alert rustls queued for the peer is written too (alert encoding path)
                let mut sink = Vec::new();
                let _ = s.write_tls(&mut sink);
                return;
            }
        }
        let mut sink = Vec::new();
        while s.wants_write() {
            if s.write_tls(&mut sink).is_err() {
                return;
            }
        }
    }
});
