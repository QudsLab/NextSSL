# KAT provenance: sikep434

- source: SIKE-Round3.zip (NIST PQC round 3 submission), file SIKE/KAT/PQCkemKAT_374.rsp
- zip sha256: 0c81c1c1c973b197331d49626b993a7b63309dffe5113fa3029ea4fd8f741778 (local copy collection/nist-pqc-r3-sike/SIKE-Round3.zip)
- rsp sha256: 99ccad44bc88d1d2871ec4d9cead0cb21e9f398f18b15b0df523de568fa03297
- first 5 of the 100 vectors recorded in kat.json (seed, pk, sk, ct, ss as hex)
- not replayed by the registry harness (no kem replay yet); the crate's own test checks the round trip. A decaps replay (sk, ct -> ss) needs no DRBG and is the first thing to add when the harness gets kem support.
