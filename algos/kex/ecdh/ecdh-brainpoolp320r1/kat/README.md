# KAT provenance: ecdh-brainpoolp320r1

Vectors were taken from the published file below (used verbatim, no vector typed by hand, none produced by libecc).

Sources (downloaded 2026-12-17):
- `testvectors_v1/ecdh_brainpoolP320r1_test.json` (Project Wycheproof, full file, 771 tests of which 489 valid)
  - URL: https://raw.githubusercontent.com/C2SP/wycheproof/d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9/testvectors_v1/ecdh_brainpoolP320r1_test.json
  - sha256: \639cc4be169477ee3bb0faa6e696a3211b23d4c137f2587a1d4c91c35944d86c

The crate test replays every `valid` case and checks that bad points are rejected, as in ecdh-brainpoolp224r1.
