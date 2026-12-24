# ORIGIN: sqisign-lvl3-r1

- NIST additional signatures round 1, SQIsign submission package
- source URL: https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-1/submission-pkg/sqisign-submission.zip
- sha256: a150723311ee13f916b5663e5caf8cfc72fc4b1ef206a2be8975f983ee8d8fe6
- Reference_Implementation/ (include, src without test directories and other levels) byte-identical
- mini-gmp/: GNU mini-gmp and mini-mpq of GMP 6.2.1 (copied from the SQUIRRELS round-1 package, lib/gmp-6.2.1) and SQIsign's mini-gmp-extra from the round-2 SQIsign package; it stands in for the system GMP the round-1 code links
- licenses: Apache-2.0 (SQIsign, LICENSE/NOTICE); mini-gmp LGPL-3.0-or-later OR GPL-2.0-or-later
