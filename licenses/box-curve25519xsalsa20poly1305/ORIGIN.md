# ORIGIN: box-curve25519xsalsa20poly1305

- repository: https://github.com/jedisct1/libsodium
- commit: 8524e1f3129409416e66cb27c921d44fb70b4c87
- license: ISC (LICENSE verbatim)
- the file closure of the called functions, byte-identical; src/libsodium/include/sodium/version.h is the repository's builds/msvc/version.h
- also (MSVC enables the SIMD paths in private/common.h): src/libsodium/crypto_stream/{salsa20/xmm6int,chacha20/dolbeau}/*.c from the same commit, byte-identical
