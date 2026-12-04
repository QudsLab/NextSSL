# KAT provenance: sikep503

- source: SIKE-Round3.zip (NIST PQC round 3 submission), file SIKE/KAT/PQCkemKAT_434.rsp
- zip sha256: 0c81c1c1c973b197331d49626b993a7b63309dffe5113fa3029ea4fd8f741778 (local copy collection/nist-pqc-r3-sike/SIKE-Round3.zip)
- rsp sha256: 6368f9bfe5347f0ad2aabe8d963186b50f0c7250edc1161715368f4592d373ba
- first 5 of the 100 vectors recorded in kat.json (seed, pk, sk, ct, ss as hex)
- not replayed by the registry harness (no kem replay yet); the crate's own test checks the round trip. A decaps replay (sk, ct -> ss) needs no DRBG and is the first thing to add when the harness gets kem support.
