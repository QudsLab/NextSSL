# KAT provenance: rsassa-pkcs1v15-3072-sha256

Vectors were extracted by script from the published Wycheproof file (no vector typed by hand, none produced by the crate under test).
Kept: the key groups with a 3072-bit modulus and e = 65537; test cases whose result is `valid` (replayed through the registry, expected to verify) and
`invalid` (the glue test requires that none verifies); `acceptable` cases and signatures of the wrong length are left out.
Counts: 7 valid, 248 invalid.

Sources:
- rsa_signature_3072_sha256_test.json
  - URL: https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/rsa_signature_3072_sha256_test.json
  - sha256: 0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43
  - downloaded: 2026-11-28
  - Wycheproof test group fields used: publicKeyAsn, tests[].msg / sig / result
