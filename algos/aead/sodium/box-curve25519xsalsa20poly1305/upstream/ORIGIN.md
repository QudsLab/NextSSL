# ORIGIN: box-curve25519xsalsa20poly1305

- repository: https://github.com/jedisct1/libsodium
- commit: 8524e1f3129409416e66cb27c921d44fb70b4c87
- license: ISC (LICENSE verbatim)
- the file closure of the called functions, byte-identical; src/libsodium/include/sodium/version.h is the repository's builds/msvc/version.h
- also (MSVC enables the SIMD paths in private/common.h): src/libsodium/crypto_stream/{salsa20/xmm6int,chacha20/dolbeau}/*.c from the same commit, byte-identical
- also (MSVC x64/ARM64 enable the AES-NI/SIMD/ARM-crypto dispatch in private/common.h, which then references
  these implementations): src/libsodium/crypto_aead/aegis128l/aegis128l_aesni.c, src/libsodium/crypto_aead/aegis128l/aegis128l_armcrypto.c, src/libsodium/crypto_aead/aegis256/aegis256_aesni.c, src/libsodium/crypto_aead/aegis256/aegis256_armcrypto.c, src/libsodium/crypto_ipcrypt/ipcrypt_aesni.c, src/libsodium/crypto_ipcrypt/ipcrypt_armcrypto.c, src/libsodium/crypto_generichash/blake2b/ref/blake2b-compress-avx2.c, src/libsodium/crypto_generichash/blake2b/ref/blake2b-compress-sse41.c, src/libsodium/crypto_generichash/blake2b/ref/blake2b-compress-ssse3.c, src/libsodium/crypto_pwhash/argon2/argon2-fill-block-avx2.c, src/libsodium/crypto_pwhash/argon2/argon2-fill-block-avx512f.c, src/libsodium/crypto_pwhash/argon2/argon2-fill-block-ssse3.c, src/libsodium/crypto_pwhash/argon2/argon2-fill-block-neon.c from the same commit, byte-identical
  (downloaded from raw.githubusercontent.com/jedisct1/libsodium/8524e1f3129409416e66cb27c921d44fb70b4c87).
- also (MSVC ARM64 enables the NEON dispatch in stream_chacha20.c and stream_salsa20.c, which then references
  these implementations; CI run 48797154921): src/libsodium/crypto_stream/chacha20/dolbeau/chacha20_dolbeau-neon.c,
  src/libsodium/crypto_stream/salsa20/xmm6int/salsa20_xmm6int-neon.c from the same commit, byte-identical
  (downloaded from raw.githubusercontent.com/jedisct1/libsodium/8524e1f3129409416e66cb27c921d44fb70b4c87).
