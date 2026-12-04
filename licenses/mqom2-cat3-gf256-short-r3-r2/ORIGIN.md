# ORIGIN: mqom2-cat3-gf256-short-r3-r2

- package: MQOM round 2 mqom2_cat3_gf256_short_r3
- source URL: https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-2/submission-pkg/mqom-submission-round2.zip
- file: mqom-submission-round2.zip
- sha256: 0d7d22260952e9c4ec4c8d9096bd1b07202cd4aefe2d7524c4c69608af0d07fa
- subtree: submission_package_v2/Reference_Implementation
- parameter set directory: mqom2_cat3_gf256_short_r3
- copied verbatim (whole subtree incl. shared include dirs) by wire batch 10
- license: NOASSERTION

## Build define (fix156)

build.rs defines `RIJNDAEL_CONSTANT_TIME_REF` on non-MSVC targets, the same toggle upstream's Makefile selects by default
(reference constant-time Rijndael). No upstream file was edited.

## Support files restored (fix156)

The wire-10 copy dropped files of the package's own sha3/ directory. Restored verbatim from the same zip (sha256 0d7d2226...07fa),
subtree submission_package_v2/Reference_Implementation/mqom2_cat3_gf256_short_r3/sha3/ (opt64/ KeccakP-1600 permutation, SnP headers, brg_endian.h, macros.h, times4 files, Makefile). Nothing edited.
build.rs compiles sha3/opt64/KeccakP-1600-opt64.c and adds sha3/opt64 to the include path, as upstream's Makefile does for the portable build.
