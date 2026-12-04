# KAT provenance: ecdh-brainpoolp256r1

Vectors were taken from the published file below (used verbatim, no vector typed by hand, none produced by libecc).

Sources (downloaded 2026-11-28):
- `testvectors_v1/ecdh_brainpoolP256r1_test.json` (Project Wycheproof, full file, 804 tests of which 517 valid)
  - URL: https://raw.githubusercontent.com/C2SP/wycheproof/d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9/testvectors_v1/ecdh_brainpoolP256r1_test.json
  - sha256: 8502c0259d85813d93cba5a664245b2d5ad1cdd3480a77337f3b377b8d63ccf4

The file uses X.509 SubjectPublicKeyInfo public keys (`encoding: asn`); the crate test extracts the point from the DER
(named-curve OID of this curve only) and replays every `valid` case against `agree`. `invalid` cases whose point itself is
bad (flags InvalidCurveAttack, ModifiedPublicPoint, IsomorphicPublicKey) must be rejected; ASN-level cases, other-curve
cases and unnamed-parameter cases are outside this API's layer and are skipped, counted in the test's log line.
