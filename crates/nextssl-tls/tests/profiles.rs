//! The providers must offer exactly what `profiles/*.toml` `[tls]` lists, in that order.

#![cfg(feature = "commonssl")]

use nextssl_tls::rustls::NamedGroup;
use nextssl_tls::{provider, Profile};

fn tls(profile: &str) -> toml::Table {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles")
        .join(format!("{profile}.toml"));
    let t: toml::Table = std::fs::read_to_string(p).unwrap().parse().unwrap();
    t["tls"].as_table().unwrap().clone()
}

fn list(t: &toml::Table, key: &str) -> Vec<String> {
    t[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

fn group_id(g: NamedGroup) -> &'static str {
    match g {
        NamedGroup::X25519MLKEM768 => "x25519-mlkem768",
        NamedGroup::secp384r1MLKEM1024 => "secp384r1-mlkem1024",
        NamedGroup::MLKEM1024 => "ml-kem-1024",
        NamedGroup::MLKEM768 => "ml-kem-768",
        other => panic!("unexpected group {other:?}"),
    }
}

fn check(profile: Profile, t: &toml::Table, groups: &str, sigs: &str) {
    let p = provider(profile);
    let suites: Vec<String> = p
        .cipher_suites
        .iter()
        .map(|s| format!("{:?}", s.suite()).replace("TLS13_", "TLS_"))
        .collect();
    assert_eq!(suites, list(t, "suites"), "{profile:?} suites");
    let g: Vec<String> = p
        .kx_groups
        .iter()
        .map(|k| group_id(k.name()).to_string())
        .collect();
    assert_eq!(g, list(t, groups), "{profile:?} groups");
    let s: Vec<String> = p
        .signature_verification_algorithms
        .mapping
        .iter()
        .map(|(scheme, _)| format!("{scheme:?}").to_lowercase().replace('_', "-"))
        .collect();
    assert_eq!(s, list(t, sigs), "{profile:?} signatures");
}

#[test]
fn profiles_match() {
    let c = tls("commonssl");
    check(Profile::CommonSsl, &c, "groups", "signatures");
    check(
        Profile::CommonSslStrict,
        &c,
        "strict_groups",
        "strict_signatures",
    );
    let t = tls("tinyssl");
    check(Profile::TinySsl, &t, "groups", "signatures");
}
