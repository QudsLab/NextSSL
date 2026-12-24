#![no_main]
//! Key import of the safe API (crates/nextssl/src/keyfmt.rs): SubjectPublicKeyInfo and PKCS#8 in DER or PEM, as a
//! user would pass a key file from elsewhere. Unknown OIDs, bad lengths and malformed DER/PEM are errors, never a
//! panic or an out-of-bounds read.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = nextssl::keyfmt::import_public(data);
    let _ = nextssl::keyfmt::import_private(data);
});
