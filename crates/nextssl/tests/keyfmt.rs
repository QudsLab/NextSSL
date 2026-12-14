//! Key containers against OpenSSL 3.5.6. The files in `tests/data/keyfmt` were made once with
//! `openssl genpkey` / `pkey` / `pkeyutl -derive` (see `tests/data/keyfmt/README.md`), so this
//! test needs no OpenSSL at run time:
//! - `<id>.pem`: OpenSSL's private key in its default form (ML-DSA / ML-KEM: seed + expanded);
//! - `<id>.pub.der`: OpenSSL's SubjectPublicKeyInfo;
//! - `<id>.ours.der`: OpenSSL's PKCS#8 in the form NextSSL exports (ML-DSA seed-only, ML-KEM
//!   expanded-only, others default);
//! - X25519 / X448: `<id>.peer.pub.der` and OpenSSL's shared secret `<id>.ss.bin`.

use nextssl::keyfmt::{export_private_in, export_public_in, import_private_in, import_public_in};
use nextssl::KeyFormat;
use nextssl_core::Kind;
use nextssl_registry::{all, lookup, new_kem_in, new_kex_in, new_rng_in, new_sign_in, Policy};
use std::path::PathBuf;

const IDS: &[&str] = &[
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "ml-kem-512",
    "ml-kem-768",
    "ml-kem-1024",
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-128f",
    "slh-dsa-sha2-192s",
    "slh-dsa-sha2-192f",
    "slh-dsa-sha2-256s",
    "slh-dsa-sha2-256f",
    "slh-dsa-shake-128s",
    "slh-dsa-shake-128f",
    "slh-dsa-shake-192s",
    "slh-dsa-shake-192f",
    "slh-dsa-shake-256s",
    "slh-dsa-shake-256f",
    "ed25519",
    "ed448",
    "x25519",
    "x448",
];

fn file(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/keyfmt")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[test]
fn openssl_keys_round_trip_byte_for_byte() {
    let any = Policy::Any;
    for &id in IDS {
        let (got, sk) = import_private_in(any, &file(&format!("{id}.pem"))).unwrap();
        assert_eq!(got, id, "private key OID");
        let spki = file(&format!("{id}.pub.der"));
        let (got, pk) = import_public_in(any, &spki).unwrap();
        assert_eq!(got, id, "public key OID");

        // our encodings equal OpenSSL's, byte for byte
        assert_eq!(
            export_public_in(any, id, &pk, KeyFormat::Der).unwrap(),
            spki,
            "{id} SPKI"
        );
        let ours = export_private_in(any, id, &sk, KeyFormat::Der).unwrap();
        assert_eq!(
            &ours[..],
            &file(&format!("{id}.ours.der"))[..],
            "{id} PKCS#8"
        );
        // and the export form imports back to the same key, as DER and as PEM
        assert_eq!(
            import_private_in(any, &ours).unwrap().1.as_bytes(),
            sk.as_bytes()
        );
        let pem = export_private_in(any, id, &sk, KeyFormat::Pem).unwrap();
        assert!(pem.starts_with(b"-----BEGIN PRIVATE KEY-----\n"));
        assert_eq!(
            import_private_in(any, &pem).unwrap().1.as_bytes(),
            sk.as_bytes()
        );
        let pem = export_public_in(any, id, &pk, KeyFormat::Pem).unwrap();
        assert_eq!(
            import_public_in(any, &pem).unwrap().1.as_bytes(),
            pk.as_bytes()
        );

        // the imported pair works together
        let mut rng = new_rng_in(all(), any, "os-entropy", &Default::default()).unwrap();
        let p = Default::default();
        match lookup(id).unwrap().kind {
            Kind::Sign => {
                let s = new_sign_in(all(), any, id, &p).unwrap();
                let sig = s.sign(&sk, b"keyfmt", b"", &mut *rng).unwrap();
                assert!(
                    s.verify(&pk, b"keyfmt", b"", &sig).unwrap(),
                    "{id} sign/verify"
                );
            }
            Kind::Kem => {
                let k = new_kem_in(all(), any, id, &p).unwrap();
                let (ct, ss) = k.encaps(&pk, &mut *rng).unwrap();
                assert_eq!(
                    k.decaps(&sk, &ct).unwrap().as_bytes(),
                    ss.as_bytes(),
                    "{id} kem"
                );
            }
            Kind::Kex => {
                let k = new_kex_in(all(), any, id, &p).unwrap();
                let (_, peer) =
                    import_public_in(any, &file(&format!("{id}.peer.pub.der"))).unwrap();
                let ss = k.agree(&sk, &peer).unwrap();
                assert_eq!(
                    ss.as_bytes(),
                    &file(&format!("{id}.ss.bin"))[..],
                    "{id} vs OpenSSL derive"
                );
            }
            k => panic!("{id}: unexpected kind {k:?}"),
        }
    }
}

#[test]
fn malformed_and_mismatched_containers_are_refused() {
    let any = Policy::Any;
    let pem = file("ml-kem-768.pem");
    let der = {
        let (_, sk) = import_private_in(any, &pem).unwrap();
        export_private_in(any, "ml-kem-768", &sk, KeyFormat::Der).unwrap()
    };
    // truncated, trailing byte, wrong PEM label, public key where a private key is expected
    assert!(import_private_in(any, &der[..der.len() - 1]).is_err());
    let mut longer = der.to_vec();
    longer.push(0);
    assert!(import_private_in(any, &longer).is_err());
    let s = String::from_utf8(pem.clone())
        .unwrap()
        .replace("PRIVATE KEY", "PUBLIC KEY");
    assert!(import_private_in(any, s.as_bytes()).is_err());
    assert!(import_private_in(any, &file("ml-kem-768.pub.der")).is_err());
    assert!(import_public_in(any, &der).is_err());
    assert!(import_private_in(any, b"").is_err());

    // "both" form whose expanded key does not belong to the seed
    let mut both = file("ml-dsa-65.pem");
    let (_, mut raw) = der::pem::decode_vec(&both).unwrap();
    let n = raw.len();
    raw[n - 1] ^= 1; // inside the expanded key, but not in rho/tr: still bound to the seed
    let ok = der::pem::encode_string("PRIVATE KEY", der::pem::LineEnding::LF, &raw).unwrap();
    assert!(import_private_in(any, ok.as_bytes()).is_ok());
    raw[n - 1] ^= 1;
    // rho is the first 32 bytes of the expanded key, which sits at the end of the container
    raw[n - 4032] ^= 1;
    both = der::pem::encode_string("PRIVATE KEY", der::pem::LineEnding::LF, &raw)
        .unwrap()
        .into_bytes();
    assert!(
        import_private_in(any, &both).is_err(),
        "ML-DSA rho mismatch must be refused"
    );

    let mut kem = der::pem::decode_vec(&pem).unwrap().1;
    let n = kem.len();
    kem[n - 1] ^= 1;
    assert!(
        import_private_in(any, &kem).is_err(),
        "ML-KEM seed/expanded mismatch must be refused"
    );

    // unknown algorithm by name, wrong key length on export
    let (_, pk) = import_public_in(any, &file("ed25519.pub.der")).unwrap();
    assert!(export_public_in(any, "sha256", &pk, KeyFormat::Der).is_err());
    assert!(export_public_in(any, "ed448", &pk, KeyFormat::Der).is_err());
}
