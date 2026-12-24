# gost28147-mesh: upstream

- Upstream: https://github.com/gost-engine/engine
- Commit: af2b7e69e855572202420ffc36bae06ccd70796b
- License: Apache-2.0 (LICENSE in this folder)
- Files: `gost89.c` -> `gost89.c`, `gost89.h` -> `gost89.h`. Modified (portability only): `gost89.c`: `void cryptopro_key_meshing(gost_ctx * ctx, unsigned char *iv) { ` -> `void cryptopro_key_meshing(gost_ctx * ctx, unsigned char *iv) { /* NextSSL patch: gost_key_nomask below, no random mask */ `, `    /* set new key */     gost_key(ctx, newkey);     OPENSSL_cleanse(newkey, sizeof(newkey));     /* Encrypt iv` -> `    /* set new key */     gost_key_nomask(ctx, newkey);     OPENSSL_cleanse(newkey, sizeof(newkey));     /* Encrypt iv`.
- Algorithm: GOST 28147-89 counter mode with CryptoPro key meshing (RFC 4357 section 2.3.2), parameter set CryptoPro-A. Spec: https://www.rfc-editor.org/rfc/rfc4357
- Byte order: the byte arrays are passed to the upstream functions as they are
