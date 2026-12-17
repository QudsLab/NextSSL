# KAT provenance: ecdh-brainpoolp384r1

Vectors were taken from the published file below (used verbatim, no vector typed by hand, none produced by libecc).

Sources (downloaded 2026-12-17):
- `testvectors_v1/ecdh_brainpoolP384r1_test.json` (Project Wycheproof, full file, 936 tests of which 641 valid)
  - URL: https://raw.githubusercontent.com/C2SP/wycheproof/d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9/testvectors_v1/ecdh_brainpoolP384r1_test.json
  - sha256: \f32542f287664e337e1cc516e879de201ac023b6759a0d0637a4b687e96fd04f

The crate test replays every `valid` case and checks that bad points are rejected, as in ecdh-brainpoolp224r1.
