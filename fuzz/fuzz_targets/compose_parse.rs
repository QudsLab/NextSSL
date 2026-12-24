#![no_main]
//! The composition-engine name parser (crates/nextssl-compose: `hmac(sha3-512)`, `pbkdf2(hmac(sha512))`, ...) with
//! arbitrary text: parse, plan and build return errors, never panic or recurse without bound (MAX_LEN, MAX_DEPTH).
use libfuzzer_sys::fuzz_target;
use nextssl_compose::Policy;

fuzz_target!(|data: &[u8]| {
    let Ok(spec) = std::str::from_utf8(data) else {
        return;
    };
    if nextssl_compose::parse(spec).is_err() {
        return;
    }
    if let Ok(c) = nextssl_compose::canonical(spec) {
        // The canonical form is a fixed point: it parses and canonicalizes to itself.
        assert_eq!(
            nextssl_compose::canonical(&c).as_deref().ok(),
            Some(c.as_str())
        );
        let _ = nextssl_compose::effective_tier(spec);
        // Building only (no derive/tag): default parameters, safe policy and the root policy.
        let _ = nextssl_compose::compose(spec, Policy::Safe);
        let _ = nextssl_compose::compose(spec, Policy::Any);
    }
});
