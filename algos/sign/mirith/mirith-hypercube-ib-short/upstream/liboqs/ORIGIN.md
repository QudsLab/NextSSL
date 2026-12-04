# ORIGIN: liboqs common code (OpenSSL compat bundle)

- repository: https://github.com/open-quantum-safe/liboqs
- commit: 7bf154f197696f5bf04be2ea4c576db86bb6a238
- license: MIT (LICENSE.txt)
- copied verbatim: src/common/{common.c,common.h,ossl_*.h,x86_64_helpers.h}, src/common/aes/*, src/common/sha2/*,
  src/common/sha3/{sha3.*,sha3_ops.h,xkcp_sha3.c,xkcp_dispatch.h,xkcp_low/KeccakP-1600/plain-64bits/*}, rand/rand.h
- used only by compat/openssl/*.h (NextSSL glue) to serve the OpenSSL calls in the upstream reference code
