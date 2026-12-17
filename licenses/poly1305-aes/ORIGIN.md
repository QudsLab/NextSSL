# poly1305-aes: poly1305aes-20050218 (verbatim)

- Source: https://cr.yp.to/mac/poly1305aes-20050218.tar.gz
- sha256 of the tarball: 1ff45c186f85a8a2533d88ae10b6ea7510be93d592c22d751db21023ef0a7133
- License: public domain (per-file headers)
- Files: poly1305_53.c, poly1305_53_constants.c, aes_big.c, aes_big_constants.c, poly1305aes_53_authenticate.c, poly1305aes_53_verify.c, poly1305aes_53_isequal.c, poly1305_53.h, aes_big.h, poly1305aes_53.h (the portable `_53` implementation: floating-point Poly1305 and table AES `aes_big`). Not modified.
- Every global is renamed `nextssl__poly1305_aes__*` by build.rs.
