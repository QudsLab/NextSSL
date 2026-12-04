# ORIGIN: picnicl5full-r3

- package: Picnic round 3 picnicl5full
- source URL: https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/Picnic-Round3.zip
- file: Picnic-Round3.zip
- sha256: addcfd924a95e6ed0b0e26f579ec88e9657e0e8e27a956cbd8480d7451260935
- subtree: picnic_submission_round3/Reference_Implementation
- parameter set directory: picnicl5full
- copied verbatim (whole subtree incl. shared include dirs) by wire batch 10
- license: NOASSERTION

## Build define (fix156)

build.rs defines `SUPERCOP=1` on non-MSVC targets. That routes picnic's key-generation randomness through `randombytes()` (shim.c, i.e. the caller's
EntropySource) instead of the /dev/urandom default (which needs __LINUX__/__WINDOWS__). NextSSL-authored shims (not upstream): compat/libkeccak.a.headers/*.h,
which forward the SUPERCOP header spelling to this package's own sha3/ directory.

## Support files restored (fix156)

The wire-10 copy dropped files of the package's own sha3/ directory. Restored verbatim from the same zip (sha256 addcfd92...0935),
subtree picnic_submission_round3/Reference_Implementation/picnicl5full/sha3/ (KeccakP-1600-reference.c/.h, macros, PlSnP-Fallback.inc, Makefile ...). Nothing edited.
build.rs compiles sha3/KeccakP-1600-reference.c, as upstream's sha3/Makefile does (wildcard *.c).
