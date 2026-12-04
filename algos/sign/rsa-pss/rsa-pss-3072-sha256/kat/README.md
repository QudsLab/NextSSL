# KAT provenance: rsa-pss-3072-sha256

Vectors were extracted by script from the published Wycheproof file (no vector typed by hand, none produced by the crate under test).
Kept: the key groups with a 3072-bit modulus and e = 65537; test cases whose result is `valid` (replayed through the registry, expected to verify) and
`invalid` (the glue test requires that none verifies); `acceptable` cases and signatures of the wrong length are left out.
Counts: 63 valid, 40 invalid.

Sources:
- rsa_pss_3072_sha256_mgf1_32_test.json
  - URL: https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/rsa_pss_3072_sha256_mgf1_32_test.json
  - sha256: cca48433e6d1accb57f65b3396c4f4dd93c776467101c3f0948e74c283fd4749
  - downloaded: 2026-11-28
  - Wycheproof test group fields used: publicKeyAsn, tests[].msg / sig / result
