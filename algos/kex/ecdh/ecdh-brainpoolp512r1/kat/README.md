# KAT provenance: ecdh-brainpoolp512r1

Vectors were taken from the published file below (used verbatim, no vector typed by hand, none produced by libecc).

Sources (downloaded 2026-12-17):
- `testvectors_v1/ecdh_brainpoolP512r1_test.json` (Project Wycheproof, full file, 794 tests of which 511 valid)
  - URL: https://raw.githubusercontent.com/C2SP/wycheproof/d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9/testvectors_v1/ecdh_brainpoolP512r1_test.json
  - sha256: \5f9d2c37b0d8daeca751f8e6467620ad1ad2bb789a6438a51a87f4830cf0f46f

The crate test replays every `valid` case and checks that bad points are rejected, as in ecdh-brainpoolp224r1.
