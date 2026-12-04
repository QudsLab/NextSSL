# KAT provenance: sikep610

- source: SIKE-Round3.zip (NIST PQC round 3 submission), file SIKE/KAT/PQCkemKAT_524.rsp
- zip sha256: 0c81c1c1c973b197331d49626b993a7b63309dffe5113fa3029ea4fd8f741778 (local copy collection/nist-pqc-r3-sike/SIKE-Round3.zip)
- rsp sha256: 08369a50dcd77250d76795db27ed8533f44cafb960df3e864f15015867c72b9f
- first 5 of the 100 vectors recorded in kat.json (seed, pk, sk, ct, ss as hex)
- not replayed by the registry harness (no kem replay yet); the crate's own test checks the round trip. A decaps replay (sk, ct -> ss) needs no DRBG and is the first thing to add when the harness gets kem support.
