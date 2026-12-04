/* NextSSL shim (not crypto): one-shot MDC-2 over the OpenSSL streaming API (default padding type 1); the context is wiped. */
#include <stddef.h>
#include <openssl/crypto.h>
#include <openssl/mdc2.h>

int ns_hash(const unsigned char *data, size_t len, unsigned char *out) {
    MDC2_CTX c;
    int ok = MDC2_Init(&c) && MDC2_Update(&c, data, len) && MDC2_Final(out, &c);
    OPENSSL_cleanse(&c, sizeof c);
    return ok ? 0 : 1;
}
