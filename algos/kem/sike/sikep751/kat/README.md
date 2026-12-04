# KAT provenance: sikep751

- source: SIKE-Round3.zip (NIST PQC round 3 submission), file SIKE/KAT/PQCkemKAT_644.rsp
- zip sha256: 0c81c1c1c973b197331d49626b993a7b63309dffe5113fa3029ea4fd8f741778 (local copy collection/nist-pqc-r3-sike/SIKE-Round3.zip)
- rsp sha256: ded12da3077ac0f74315e7142f5d3a877fc907bc5546657f1cac9ca8986a2984
- first 5 of the 100 vectors recorded in kat.json (seed, pk, sk, ct, ss as hex)
- not replayed by the registry harness (no kem replay yet); the crate's own test checks the round trip. A decaps replay (sk, ct -> ss) needs no DRBG and is the first thing to add when the harness gets kem support.
