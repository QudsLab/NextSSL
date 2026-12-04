# KAT provenance: rsassa-pkcs1v15-2048-sha256

Vectors were extracted by script from the published Wycheproof file (no vector typed by hand, none produced by the crate under test).
Kept: the key groups with a 2048-bit modulus and e = 65537; test cases whose result is `valid` (replayed through the registry, expected to verify) and
`invalid` (the glue test requires that none verifies); `acceptable` cases and signatures of the wrong length are left out.
Counts: 7 valid, 247 invalid.

Sources:
- rsa_signature_2048_sha256_test.json
  - URL: https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/rsa_signature_2048_sha256_test.json
  - sha256: 94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393
  - downloaded: 2026-11-28
  - Wycheproof test group fields used: publicKeyAsn, tests[].msg / sig / result
