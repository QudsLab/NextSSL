# KAT provenance: rsa-pss-4096-sha256

Vectors were extracted by script from the published Wycheproof file (no vector typed by hand, none produced by the crate under test).
Kept: the key groups with a 4096-bit modulus and e = 65537; test cases whose result is `valid` (replayed through the registry, expected to verify) and
`invalid` (the glue test requires that none verifies); `acceptable` cases and signatures of the wrong length are left out.
Counts: 63 valid, 40 invalid.

Sources:
- rsa_pss_4096_sha256_mgf1_32_test.json
  - URL: https://raw.githubusercontent.com/C2SP/wycheproof/master/testvectors_v1/rsa_pss_4096_sha256_mgf1_32_test.json
  - sha256: e627cbf5139a01e0a446c4fe15911f6268224fdd3ef4a1eb714b3942b5686410
  - downloaded: 2026-11-28
  - Wycheproof test group fields used: publicKeyAsn, tests[].msg / sig / result
