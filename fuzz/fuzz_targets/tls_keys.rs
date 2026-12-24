#![no_main]
//! The DER parsers of nextssl-tls: PKCS#8 private keys (`KeyProvider::load_private_key`, RustCrypto `pkcs8` plus
//! our seed/expanded-key choice for ML-DSA) and the signature verification algorithms the provider gives webpki
//! (ML-DSA public key, message and signature all attacker-chosen, as in a peer certificate). Errors only.
use libfuzzer_sys::fuzz_target;
use nextssl_tls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

#[path = "../common/tls.rs"]
mod tls;

/// One length byte per part (the rest goes to the last part).
fn split3(data: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let take = |d: &'_ [u8]| -> (usize, usize) {
        match d.split_first() {
            Some((&l, r)) => (1, (usize::from(l) * 24).min(r.len())),
            None => (0, 0),
        }
    };
    let (h1, l1) = take(data);
    let (a, rest) = data[h1..].split_at(l1);
    let (h2, l2) = take(rest);
    let (b, c) = rest[h2..].split_at(l2);
    (a, b, c)
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let p = nextssl_tls::provider(tls::profile(sel));
    if sel & 0x80 == 0 {
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(rest.to_vec()));
        let _ = p.key_provider.load_private_key(der);
    } else {
        let (pk, msg, sig) = split3(rest);
        for alg in p.signature_verification_algorithms.all {
            let _ = alg.verify_signature(pk, msg, sig);
        }
    }
});
