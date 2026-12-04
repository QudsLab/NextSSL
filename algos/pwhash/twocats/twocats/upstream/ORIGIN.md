# ORIGIN: twocats

- package: Password Hashing Competition submission TwoCats-v0 (Bill Cox)
- source URL: https://password-hashing.net/submissions/TwoCats-v0.tar.gz
- sha256: 875342671a95b6c15b297036f9e523821cf9df82a38439ae4a0ca36e34e45df5
- copied verbatim: twocats/{twocats/twocats-common.c, twocats/twocats-ref.c, twocats/twocats-blake2s.c, twocats/twocats-blake2b.c, twocats/twocats-sha256.c, twocats/twocats-sha512.c, twocats/twocats.h, twocats/twocats-internal.h, blake2-ref/blake2.h, blake2-ref/blake2-impl.h, blake2-ref/blake2s-ref.c, blake2-ref/blake2b-ref.c}
- license: CC0-1.0 (COPYING, verbatim). README: the author places his code in the public domain; twocats-test.c (not copied) borrows BSD/MIT-like parts.
- the SSE BLAKE2 variant (blake2-sse) is not copied: the portable blake2-ref path is selected by undefining __SSE2__/__AVX2__ in build.rs; the unthreaded twocats-ref.c is compiled.
- OpenSSL SHA-256/SHA-512 context calls (twocats-sha256.c, twocats-sha512.c) are served by the OpenSSL compat bundle (compat/openssl/sha.h over liboqs)
