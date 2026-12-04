# ORIGIN: juliusv1draft

- package: SUPERCOP crypto_aead/juliusv1draft
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from collection/supercop-crypto_aead/juliusv1draft
- license: unknown (per-implementation notices kept in upstream/ where present)

## Build define (fix156)

build.rs force-includes <stdio.h> on non-MSVC targets: upstream aes.c calls printf/puts in a debug helper without including it (implicit declaration is an error in current compilers). No upstream file edited.

## Single translation unit (fix156)

Upstream encrypt.c includes functions.c, which includes "AES/aes.c" textually, so the scheme is one translation unit. build.rs compiles only encrypt.c (compiling aes.c/functions.c separately would duplicate every symbol). compat/AES/aes.c (ours) forwards the include to upstream/ref/aes.c.
