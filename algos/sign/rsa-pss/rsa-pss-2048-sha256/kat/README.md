# KAT provenance: rsa-pss-2048-sha256

Vectors were extracted by script from the published Wycheproof file (no vector typed by hand, none produced by the crate under test).
Kept: the key groups with a 2048-bit modulus and e = 65537; test cases whose result is `valid` (replayed through the registry, expected to verify) and
`invalid` (the glue test requires that none verifies); `acceptable` cases and signatures of the wrong length are left out.
Counts: 63 valid, 40 invalid.

Sources:
- rsa_pss_2048_sha256_mgf1_32_test.json
  - URL: https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/rsa_pss_2048_sha256_mgf1_32_test.json
  - sha256: 7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c
  - downloaded: 2026-11-28
  - Wycheproof test group fields used: publicKeyAsn, tests[].msg / sig / result
