# ORIGIN: liboqs common code used by rainbow1acyclicc363232

- repository: https://github.com/open-quantum-safe/liboqs
- commit: 7bf154f197696f5bf04be2ea4c576db86bb6a238
- license: MIT
- files copied verbatim: src/common/common.c, src/common/common.h, src/common/ossl_functions.h, src/common/ossl_helpers.h, src/common/x86_64_helpers.h, src/common/sha2/sha2.c, src/common/sha2/sha2.h, src/common/sha2/sha2_c.c, src/common/sha2/sha2_impl.c, src/common/sha2/sha2_local.h, src/common/sha2/sha2_ops.h, src/common/aes/aes.c, src/common/aes/aes.h, src/common/aes/aes_c.c, src/common/aes/aes_impl.c, src/common/aes/aes_local.h, src/common/aes/aes_ops.h
- used only for the SHA-2 and AES-256 (ECB, rng.c's AES-CTR DRBG) that Rainbow's OpenSSL calls need (compat/openssl/*.h map the OpenSSL API onto it)
